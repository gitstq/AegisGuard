"""
Request Analyzer & Risk Scorer
请求分析器与风险评分器
"""

import re
import time
from typing import Dict, Optional, Tuple
from .fingerprints import (
    AI_UA_PATTERNS,
    AI_IP_RANGES,
    SUSPICIOUS_PATTERNS,
    GOOD_BOT_PATTERNS,
    RISK_THRESHOLDS,
)


class RequestAnalyzer:
    """Analyzes HTTP requests and calculates risk scores for AI crawler detection."""

    def __init__(self, config: Optional[Dict] = None):
        """Initialize request analyzer.

        Args:
            config: Configuration dictionary with thresholds and settings.
        """
        self._config = config or {}
        self._thresholds = self._config.get("risk_scoring", RISK_THRESHOLDS)

        # Compile UA patterns for efficiency
        self._ai_ua_regex = re.compile(
            "|".join(re.escape(p) for p in AI_UA_PATTERNS),
            re.IGNORECASE
        )
        self._good_bot_regex = re.compile(
            "|".join(re.escape(p) for p in GOOD_BOT_PATTERNS),
            re.IGNORECASE
        )

        # Request history for behavior analysis (IP -> list of timestamps)
        self._request_history: Dict[str, list] = {}
        self._max_history = 1000

    def analyze(
        self,
        method: str,
        path: str,
        headers: Dict[str, str],
        client_ip: str,
        cookies: Optional[Dict[str, str]] = None,
    ) -> Dict:
        """Analyze a request and return risk assessment.

        Args:
            method: HTTP method (GET, POST, etc.).
            path: Request path.
            headers: Request headers dictionary.
            client_ip: Client IP address.
            cookies: Request cookies dictionary.

        Returns:
            Dictionary with risk analysis results.
        """
        now = time.time()
        risk_factors = []
        total_score = 0.0

        # 1. User-Agent analysis
        ua = headers.get("user-agent", "")
        ua_score, ua_details = self._analyze_ua(ua)
        if ua_score > 0:
            risk_factors.append({"factor": "user_agent", "score": ua_score, "details": ua_details})
            total_score += ua_score

        # 2. IP range analysis
        ip_score, ip_details = self._analyze_ip(client_ip)
        if ip_score > 0:
            risk_factors.append({"factor": "ip_range", "score": ip_score, "details": ip_details})
            total_score += ip_score

        # 3. Header analysis
        header_score, header_details = self._analyze_headers(headers)
        if header_score > 0:
            risk_factors.append({"factor": "headers", "score": header_score, "details": header_details})
            total_score += header_score

        # 4. Behavior analysis (request rate)
        behavior_score, behavior_details = self._analyze_behavior(client_ip, now)
        if behavior_score > 0:
            risk_factors.append({"factor": "behavior", "score": behavior_score, "details": behavior_details})
            total_score += behavior_score

        # 5. Cookie analysis
        cookie_score, cookie_details = self._analyze_cookies(cookies or {})
        if cookie_score > 0:
            risk_factors.append({"factor": "cookies", "score": cookie_score, "details": cookie_details})
            total_score += cookie_score

        # 6. Path analysis
        path_score, path_details = self._analyze_path(path)
        if path_score > 0:
            risk_factors.append({"factor": "path", "score": path_score, "details": path_details})
            total_score += path_score

        # Normalize total score to 0.0-1.0
        normalized_score = min(1.0, total_score)

        # Determine risk level and action
        risk_level = self._get_risk_level(normalized_score)
        action = self._get_action(risk_level)

        return {
            "score": round(normalized_score, 4),
            "risk_level": risk_level,
            "action": action,
            "factors": risk_factors,
            "is_ai_crawler": normalized_score >= self._thresholds.get("high_threshold", 0.8),
            "is_suspicious": normalized_score >= self._thresholds.get("medium_threshold", 0.6),
            "is_verified": cookies and cookies.get("aegis_verified"),
            "timestamp": now,
        }

    def _analyze_ua(self, ua: str) -> Tuple[float, str]:
        """Analyze User-Agent string for AI crawler patterns.

        Args:
            ua: User-Agent string.

        Returns:
            Tuple of (score, details).
        """
        if not ua:
            return SUSPICIOUS_PATTERNS["no_accept_header"]["weight"], "Empty User-Agent"

        # Check for known AI crawlers
        if self._ai_ua_regex.search(ua):
            # Check if it's a good bot (search engine)
            if self._good_bot_regex.search(ua):
                return 0.0, "Known search engine bot (whitelisted)"
            return SUSPICIOUS_PATTERNS["bot_ua_pattern"]["weight"], f"AI crawler UA pattern detected: {ua[:80]}"

        # Check for common non-browser UAs
        non_browser_patterns = ["python-requests", "httpx", "Go-http-client", "curl/", "wget/", "java/", "axios"]
        for pattern in non_browser_patterns:
            if pattern.lower() in ua.lower():
                return 0.4, f"Non-browser client detected: {pattern}"

        return 0.0, "Normal browser User-Agent"

    def _analyze_ip(self, ip: str) -> Tuple[float, str]:
        """Analyze IP address against known AI crawler ranges.

        Args:
            ip: Client IP address.

        Returns:
            Tuple of (score, details).
        """
        for prefix in AI_IP_RANGES:
            if ip.startswith(prefix):
                return 0.6, f"IP in known AI crawler range: {prefix}*"

        # Check for common datacenter/proxy patterns
        if self._is_datacenter_ip(ip):
            return 0.3, "IP appears to be from datacenter/proxy"

        return 0.0, "IP not in known AI ranges"

    def _is_datacenter_ip(self, ip: str) -> bool:
        """Simple heuristic for datacenter IP detection.

        Args:
            ip: IP address.

        Returns:
            True if IP appears to be from a datacenter.
        """
        # Common datacenter IP patterns (simplified)
        datacenter_prefixes = [
            "10.", "172.16.", "172.17.", "172.18.", "172.19.",
            "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
            "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
            "172.30.", "172.31.",
        ]
        for prefix in datacenter_prefixes:
            if ip.startswith(prefix):
                return True
        return False

    def _analyze_headers(self, headers: Dict[str, str]) -> Tuple[float, str]:
        """Analyze request headers for suspicious patterns.

        Args:
            headers: Request headers.

        Returns:
            Tuple of (score, details).
        """
        score = 0.0
        details = []

        # Check for missing common browser headers
        if "accept" not in headers:
            score += SUSPICIOUS_PATTERNS["no_accept_header"]["weight"]
            details.append("Missing Accept header")

        if "accept-language" not in headers:
            score += 0.15
            details.append("Missing Accept-Language header")

        if "referer" not in headers:
            score += SUSPICIOUS_PATTERNS["no_referer"]["weight"]
            details.append("Missing Referer header")

        # Check for HEAD-only requests (common crawler behavior)
        # Note: method is checked separately in analyze()

        # Check for suspicious header values
        accept = headers.get("accept", "")
        if accept and "*/*" == accept.strip():
            score += 0.1
            details.append("Generic Accept header (*/*)")

        if not details:
            return 0.0, "Headers look normal"

        return min(0.5, score), "; ".join(details)

    def _analyze_behavior(self, ip: str, now: float) -> Tuple[float, str]:
        """Analyze request behavior patterns.

        Args:
            ip: Client IP address.
            now: Current timestamp.

        Returns:
            Tuple of (score, details).
        """
        if ip not in self._request_history:
            self._request_history[ip] = []

        # Add current request
        self._request_history[ip].append(now)

        # Trim old entries
        cutoff = now - 3600  # Keep 1 hour of history
        self._request_history[ip] = [
            ts for ts in self._request_history[ip] if ts > cutoff
        ]

        # Check request rate
        recent_count = len([
            ts for ts in self._request_history[ip]
            if ts > now - 60
        ])

        high_rate_config = SUSPICIOUS_PATTERNS["high_request_rate"]
        if recent_count > high_rate_config["threshold"]:
            return 0.5, f"High request rate: {recent_count} requests in 60s"

        # Check sequential crawl pattern
        sequential_count = len([
            ts for ts in self._request_history[ip]
            if ts > now - 30
        ])
        sequential_config = SUSPICIOUS_PATTERNS["sequential_crawl"]
        if sequential_count > sequential_config["threshold"]:
            return 0.4, f"Sequential crawl pattern: {sequential_count} requests in 30s"

        return 0.0, f"Normal request rate: {recent_count}/min"

    def _analyze_cookies(self, cookies: Dict[str, str]) -> Tuple[float, str]:
        """Analyze request cookies.

        Args:
            cookies: Request cookies.

        Returns:
            Tuple of (score, details).
        """
        if not cookies:
            return SUSPICIOUS_PATTERNS["no_cookies"]["weight"], "No cookies sent"

        if "aegis_verified" in cookies:
            return 0.0, "AegisGuard verification cookie present"

        return 0.0, "Cookies present"

    def _analyze_path(self, path: str) -> Tuple[float, str]:
        """Analyze request path for suspicious patterns.

        Args:
            path: Request path.

        Returns:
            Tuple of (score, details).
        """
        # Check for honeypot paths
        honeypot_patterns = ["/hidden/", "/secret/", "/.env", "/.git", "/wp-admin", "/admin"]
        for pattern in honeypot_patterns:
            if pattern in path.lower():
                return SUSPICIOUS_PATTERNS["honeypot_triggered"]["weight"], f"Honeypot path accessed: {path}"

        # Check for common crawler paths
        crawler_paths = ["/robots.txt", "/sitemap.xml", "/feed", "/rss"]
        for cp in crawler_paths:
            if path.lower() == cp:
                return 0.1, f"Crawler-specific path: {path}"

        return 0.0, "Normal path"

    def _get_risk_level(self, score: float) -> str:
        """Determine risk level from score.

        Args:
            score: Risk score (0.0-1.0).

        Returns:
            Risk level string.
        """
        if score >= self._thresholds.get("critical_threshold", 0.95):
            return "critical"
        if score >= self._thresholds.get("high_threshold", 0.8):
            return "high"
        if score >= self._thresholds.get("medium_threshold", 0.6):
            return "medium"
        if score >= self._thresholds.get("low_threshold", 0.3):
            return "low"
        return "safe"

    def _get_action(self, risk_level: str) -> str:
        """Determine action based on risk level.

        Args:
            risk_level: Risk level string.

        Returns:
            Action string.
        """
        actions = self._config.get("risk_scoring", {}).get("action", {
            "safe": "allow",
            "low": "log",
            "medium": "challenge",
            "high": "block",
            "critical": "block_and_ban",
        })
        return actions.get(risk_level, "allow")

    def get_stats(self) -> Dict:
        """Get analyzer statistics.

        Returns:
            Dictionary with statistics.
        """
        total_ips = len(self._request_history)
        total_requests = sum(len(ts_list) for ts_list in self._request_history.values())
        return {
            "tracked_ips": total_ips,
            "total_requests_analyzed": total_requests,
        }

    def cleanup(self) -> None:
        """Clean up old request history."""
        now = time.time()
        cutoff = now - 3600
        for ip in list(self._request_history.keys()):
            self._request_history[ip] = [
                ts for ts in self._request_history[ip] if ts > cutoff
            ]
            if not self._request_history[ip]:
                del self._request_history[ip]
