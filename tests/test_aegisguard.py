"""
AegisGuard Unit Tests
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.config import ConfigManager
from src.analyzer import RequestAnalyzer
from src.reputation import IPReputation
from src.ratelimit import RateLimiter, SlidingWindowCounter
from src.challenge import JSChallenge
from src.logger import AccessLogger


class TestConfigManager(unittest.TestCase):
    """Test configuration manager."""

    def test_default_config(self):
        """Test default configuration loading."""
        config = ConfigManager()
        self.assertEqual(config.get("server.host"), "0.0.0.0")
        self.assertEqual(config.get("server.port"), 8080)
        self.assertTrue(config.get("protection.enabled"))

    def test_get_nested(self):
        """Test nested config access."""
        config = ConfigManager()
        self.assertEqual(config.get("risk_scoring.action.high"), "block")
        self.assertIsNone(config.get("nonexistent.path"))

    def test_set_nested(self):
        """Test setting nested config values."""
        config = ConfigManager()
        config.set("server.port", 9090)
        self.assertEqual(config.get("server.port"), 9090)

    def test_env_override(self):
        """Test environment variable override."""
        os.environ["AEGIS_SERVER__PORT"] = "7777"
        config = ConfigManager()
        self.assertEqual(config.get("server.port"), 7777)
        del os.environ["AEGIS_SERVER__PORT"]

    def test_validate(self):
        """Test configuration validation."""
        config = ConfigManager()
        issues = config.validate()
        self.assertEqual(len(issues), 0)

        config.set("server.port", 99999)
        issues = config.validate()
        self.assertTrue(len(issues) > 0)

    def test_yaml_parsing(self):
        """Test YAML-like config parsing."""
        config = ConfigManager()
        parsed = config._parse_value("true")
        self.assertTrue(parsed)

        parsed = config._parse_value("false")
        self.assertFalse(parsed)

        parsed = config._parse_value("42")
        self.assertEqual(parsed, 42)

        parsed = config._parse_value("3.14")
        self.assertAlmostEqual(parsed, 3.14)

        parsed = config._parse_value("null")
        self.assertIsNone(parsed)


class TestRequestAnalyzer(unittest.TestCase):
    """Test request analyzer."""

    def setUp(self):
        self.analyzer = RequestAnalyzer()

    def test_normal_request(self):
        """Test analysis of a normal browser request."""
        headers = {
            "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
            "accept": "text/html,application/xhtml+xml",
            "accept-language": "en-US,en;q=0.9",
            "referer": "https://example.com/",
        }
        result = self.analyzer.analyze("GET", "/", headers, "192.168.1.1", {"session": "abc"})
        self.assertLess(result["score"], 0.3)
        self.assertEqual(result["risk_level"], "safe")

    def test_ai_crawler_detection(self):
        """Test AI crawler detection."""
        headers = {
            "user-agent": "GPTBot/1.0",
            "accept": "*/*",
        }
        result = self.analyzer.analyze("GET", "/", headers, "23.98.142.100")
        self.assertGreater(result["score"], 0.6)
        self.assertTrue(result["is_ai_crawler"])

    def test_claude_bot_detection(self):
        """Test Claude bot detection."""
        headers = {"user-agent": "ClaudeBot/1.0"}
        result = self.analyzer.analyze("GET", "/", headers, "1.2.3.4")
        self.assertGreater(result["score"], 0.6)

    def test_good_bot_whitelisted(self):
        """Test that good bots (search engines) are not flagged as AI crawlers."""
        headers = {
            "user-agent": "Googlebot/2.1",
            "accept": "text/html,application/xhtml+xml",
            "accept-language": "en-US,en;q=0.9",
            "referer": "https://example.com/",
        }
        result = self.analyzer.analyze("GET", "/robots.txt", headers, "66.249.70.1", {"session": "abc"})
        # Good bots should not be flagged as AI crawlers
        self.assertFalse(result["is_ai_crawler"])

    def test_honeypot_detection(self):
        """Test honeypot path detection."""
        headers = {"user-agent": "Mozilla/5.0"}
        result = self.analyzer.analyze("GET", "/hidden/link", headers, "1.2.3.4")
        self.assertGreater(result["score"], 0.8)

    def test_missing_headers(self):
        """Test detection of requests with missing headers."""
        headers = {"user-agent": "python-requests/2.28.0"}
        result = self.analyzer.analyze("GET", "/", headers, "1.2.3.4")
        self.assertGreater(result["score"], 0.3)

    def test_no_cookies(self):
        """Test detection of requests without cookies."""
        headers = {
            "user-agent": "SomeBot/1.0",
            "accept": "*/*",
        }
        result = self.analyzer.analyze("GET", "/", headers, "1.2.3.4")
        self.assertGreater(result["score"], 0.2)


class TestIPReputation(unittest.TestCase):
    """Test IP reputation engine."""

    def setUp(self):
        self.rep = IPReputation(initial_score=1.0, ban_threshold=0.1)

    def test_initial_score(self):
        """Test initial reputation score."""
        self.assertEqual(self.rep.get_score("1.2.3.4"), 1.0)

    def test_normal_request(self):
        """Test normal request doesn't lower score much."""
        self.rep.record_request("1.2.3.4", is_suspicious=False)
        score = self.rep.get_score("1.2.3.4")
        self.assertGreater(score, 0.9)

    def test_suspicious_request(self):
        """Test suspicious request lowers score."""
        for _ in range(10):
            self.rep.record_request("1.2.3.4", is_suspicious=True)
        score = self.rep.get_score("1.2.3.4")
        self.assertLess(score, 0.5)

    def test_ban(self):
        """Test IP banning."""
        self.rep.ban_ip("1.2.3.4")
        self.assertTrue(self.rep.is_banned("1.2.3.4"))
        self.assertEqual(self.rep.get_score("1.2.3.4"), 0.0)

    def test_unban(self):
        """Test IP unbanning."""
        self.rep.ban_ip("1.2.3.4")
        self.rep.unban_ip("1.2.3.4")
        self.assertFalse(self.rep.is_banned("1.2.3.4"))

    def test_stats(self):
        """Test statistics."""
        self.rep.record_request("1.2.3.4")
        self.rep.record_request("5.6.7.8")
        stats = self.rep.get_stats()
        self.assertEqual(stats["total_tracked"], 2)

    def test_top_offenders(self):
        """Test top offenders list."""
        for _ in range(5):
            self.rep.record_request("1.2.3.4", is_suspicious=True)
        self.rep.record_request("5.6.7.8")
        offenders = self.rep.get_top_offenders(5)
        self.assertEqual(len(offenders), 2)
        self.assertEqual(offenders[0]["ip"], "1.2.3.4")


class TestRateLimiter(unittest.TestCase):
    """Test rate limiter."""

    def test_sliding_window_allow(self):
        """Test allowing requests under limit."""
        limiter = SlidingWindowCounter(window_seconds=60, max_requests=10)
        for _ in range(5):
            allowed, remaining = limiter.is_allowed("1.2.3.4")
            self.assertTrue(allowed)

    def test_sliding_window_block(self):
        """Test blocking requests over limit."""
        limiter = SlidingWindowCounter(window_seconds=60, max_requests=3)
        for _ in range(3):
            limiter.is_allowed("1.2.3.4")
        allowed, remaining = limiter.is_allowed("1.2.3.4")
        self.assertFalse(allowed)
        self.assertEqual(remaining, 0)

    def test_multi_level_limiter(self):
        """Test multi-level rate limiter."""
        limiter = RateLimiter(requests_per_second=5, requests_per_minute=10, burst_size=20)
        for _ in range(5):
            allowed, reason, remaining = limiter.check("1.2.3.4")
            self.assertTrue(allowed)

    def test_reset(self):
        """Test rate limit reset."""
        limiter = SlidingWindowCounter(window_seconds=60, max_requests=1)
        limiter.is_allowed("1.2.3.4")
        limiter.reset("1.2.3.4")
        allowed, _ = limiter.is_allowed("1.2.3.4")
        self.assertTrue(allowed)


class TestJSChallenge(unittest.TestCase):
    """Test JavaScript challenge generator."""

    def setUp(self):
        self.challenge = JSChallenge()

    def test_generate_challenge(self):
        """Test challenge generation."""
        result = self.challenge.generate_challenge("1.2.3.4")
        self.assertIn("challenge_id", result)
        self.assertIn("html", result)
        self.assertIn("js_code", result)
        self.assertIn("Security Verification", result["html"])
        self.assertIn(".cookie", result["js_code"])

    def test_pending_count(self):
        """Test pending challenge count."""
        self.assertEqual(self.challenge.pending_count, 0)
        self.challenge.generate_challenge("1.2.3.4")
        self.assertEqual(self.challenge.pending_count, 1)

    def test_cleanup(self):
        """Test expired challenge cleanup."""
        self.challenge.generate_challenge("1.2.3.4")
        # Challenges expire after 5 minutes, so cleanup should not remove yet
        removed = self.challenge.cleanup_expired()
        self.assertEqual(removed, 0)


class TestAccessLogger(unittest.TestCase):
    """Test access logger."""

    def setUp(self):
        self.logger = AccessLogger(console=False)

    def test_log_entry(self):
        """Test logging an entry."""
        self.logger.log(
            "1.2.3.4", "GET", "/", "ALLOWED", 0.1, "safe", "allow",
            "Mozilla/5.0", "Normal request"
        )
        stats = self.logger.get_stats()
        self.assertEqual(stats["summary"]["total_requests"], 1)
        self.assertEqual(stats["summary"]["allowed"], 1)

    def test_block_logging(self):
        """Test logging blocked requests."""
        self.logger.log(
            "1.2.3.4", "GET", "/", "BLOCKED", 0.9, "high", "block",
            "GPTBot", "AI crawler detected"
        )
        stats = self.logger.get_stats()
        self.assertEqual(stats["summary"]["blocked"], 1)
        self.assertEqual(stats["summary"]["ai_crawlers_detected"], 1)

    def test_export_markdown(self):
        """Test Markdown export."""
        self.logger.log("1.2.3.4", "GET", "/test", "BLOCKED", 0.8, "high", "block", "Bot", "Test")
        md = self.logger.export_markdown()
        self.assertIn("AegisGuard Protection Report", md)
        self.assertIn("/test", md)

    def test_clear(self):
        """Test clearing log data."""
        self.logger.log("1.2.3.4", "GET", "/", "ALLOWED", 0.0, "safe", "allow")
        self.logger.clear()
        stats = self.logger.get_stats()
        self.assertEqual(stats["summary"]["total_requests"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
