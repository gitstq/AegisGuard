"""
AegisGuard Proxy Server
AegisGuard 反向代理服务器 - 核心请求拦截与转发引擎
"""

import http.client
import http.server
import json
import os
import socket
import threading
import time
import urllib.parse
from typing import Dict, Optional, Tuple
from .config import ConfigManager
from .analyzer import RequestAnalyzer
from .reputation import IPReputation
from .ratelimit import RateLimiter
from .challenge import JSChallenge
from .logger import AccessLogger
from .dashboard import DashboardServer
from . import __version__


class ProxyRequestHandler(http.server.BaseHTTPRequestHandler):
    """HTTP request handler that proxies requests through AegisGuard protection."""

    # Shared instances (set by AegisGuardServer)
    config: ConfigManager = None  # type: ignore
    analyzer: RequestAnalyzer = None  # type: ignore
    reputation: IPReputation = None  # type: ignore
    rate_limiter: RateLimiter = None  # type: ignore
    challenge: JSChallenge = None  # type: ignore
    access_logger: AccessLogger = None  # type: ignore

    def log_message(self, format, *args):
        """Suppress default request logging (handled by AccessLogger)."""
        pass

    def _get_client_ip(self) -> str:
        """Extract client IP from request, handling proxies.

        Returns:
            Client IP address.
        """
        # Check X-Forwarded-For header (for reverse proxy setups)
        forwarded = self.headers.get("X-Forwarded-For", "")
        if forwarded:
            return forwarded.split(",")[0].strip()

        # Check X-Real-IP header
        real_ip = self.headers.get("X-Real-IP", "")
        if real_ip:
            return real_ip.strip()

        return self.client_address[0]

    def _get_upstream_connection(self) -> http.client.HTTPConnection:
        """Create connection to upstream server.

        Returns:
            HTTPConnection to upstream.
        """
        upstream = self.config.get("server.upstream", "http://localhost:3000")
        parsed = urllib.parse.urlparse(upstream)

        if upstream.startswith("https://"):
            conn = http.client.HTTPSConnection(parsed.hostname, parsed.port or 443, timeout=30)
        else:
            conn = http.client.HTTPConnection(parsed.hostname, parsed.port or 80, timeout=30)

        return conn

    def _parse_cookies(self) -> Dict[str, str]:
        """Parse cookies from request.

        Returns:
            Dictionary of cookie name-value pairs.
        """
        cookies = {}
        cookie_header = self.headers.get("Cookie", "")
        if cookie_header:
            for item in cookie_header.split(";"):
                item = item.strip()
                if "=" in item:
                    name, value = item.split("=", 1)
                    cookies[name.strip()] = value.strip()
        return cookies

    def _get_all_headers(self) -> Dict[str, str]:
        """Get all request headers as dictionary.

        Returns:
            Dictionary of headers.
        """
        headers = {}
        for key in self.headers:
            headers[key] = self.headers[key]
        return headers

    def _is_whitelisted(self, path: str, user_agent: str, client_ip: str) -> Tuple[bool, str]:
        """Check if request should bypass protection.

        Args:
            path: Request path.
            user_agent: User-Agent string.
            client_ip: Client IP address.

        Returns:
            Tuple of (is_whitelisted, reason).
        """
        # Check whitelisted paths
        whitelist_paths = self.config.get("whitelist.paths", [])
        for wp in whitelist_paths:
            if path == wp or path.startswith(wp.rstrip("/") + "/"):
                return True, f"Whitelisted path: {path}"

        # Check whitelisted IPs
        whitelist_ips = self.config.get("whitelist.ip_addresses", [])
        if client_ip in whitelist_ips:
            return True, f"Whitelisted IP: {client_ip}"

        # Check whitelisted user agents
        whitelist_uas = self.config.get("whitelist.user_agents", [])
        for ua_pattern in whitelist_uas:
            if ua_pattern.lower() in user_agent.lower():
                return True, f"Whitelisted UA: {ua_pattern}"

        return False, ""

    def _is_blacklisted(self, user_agent: str, client_ip: str) -> Tuple[bool, str]:
        """Check if request should be blocked immediately.

        Args:
            user_agent: User-Agent string.
            client_ip: Client IP address.

        Returns:
            Tuple of (is_blacklisted, reason).
        """
        # Check blacklisted IPs
        blacklist_ips = self.config.get("blacklist.ip_addresses", [])
        if client_ip in blacklist_ips:
            return True, f"Blacklisted IP: {client_ip}"

        # Check blacklisted user agents
        blacklist_uas = self.config.get("blacklist.user_agents", [])
        for ua_pattern in blacklist_uas:
            if ua_pattern.lower() in user_agent.lower():
                return True, f"Blacklisted UA: {ua_pattern}"

        return False, ""

    def _handle_protection(self, method: str, path: str) -> bool:
        """Run protection checks on the request.

        Args:
            method: HTTP method.
            path: Request path.

        Returns:
            True if request was handled (blocked/challenged), False to allow proxying.
        """
        client_ip = self._get_client_ip()
        headers = self._get_all_headers()
        user_agent = headers.get("user-agent", "")
        cookies = self._parse_cookies()

        # Check if protection is enabled
        if not self.config.get("protection.enabled", True):
            return False

        # Check whitelist
        is_whitelisted, whitelist_reason = self._is_whitelisted(path, user_agent, client_ip)
        if is_whitelisted:
            self.access_logger.log(
                client_ip, method, path, "ALLOWED", 0.0, "safe", "allow",
                user_agent, whitelist_reason
            )
            return False

        # Check blacklist
        is_blacklisted, blacklist_reason = self._is_blacklisted(user_agent, client_ip)
        if is_blacklisted:
            self._send_block_response(403, blacklist_reason)
            self.access_logger.log(
                client_ip, method, path, "BLOCKED", 1.0, "critical", "block",
                user_agent, blacklist_reason
            )
            self.reputation.ban_ip(client_ip)
            return True

        # Check IP ban
        if self.reputation.is_banned(client_ip):
            self._send_block_response(403, "IP is banned")
            self.access_logger.log(
                client_ip, method, path, "BLOCKED", 1.0, "critical", "block_and_ban",
                user_agent, "IP is banned"
            )
            return True

        # Check rate limits
        if self.config.get("protection.rate_limiting", True):
            allowed, reason, remaining = self.rate_limiter.check(client_ip)
            if not allowed:
                self._send_rate_limit_response()
                self.access_logger.log(
                    client_ip, method, path, "RATE_LIMITED", 0.7, "high", "block",
                    user_agent, f"Rate limited: {reason}"
                )
                self.reputation.record_request(client_ip, is_suspicious=True)
                return True

        # Check honeypot
        if self.config.get("protection.honeypot", True):
            honeypot_paths = self.config.get("honeypot.trap_paths", [])
            if path in honeypot_paths:
                self._send_block_response(200, "Honeypot triggered")
                self.access_logger.log(
                    client_ip, method, path, "HONEYPOT", 1.0, "critical", "block_and_ban",
                    user_agent, "Honeypot link accessed"
                )
                ban_duration = self.config.get("honeypot.ban_duration", 86400)
                self.reputation.ban_ip(client_ip, ban_duration)
                return True

        # Analyze request
        analysis = self.analyzer.analyze(method, path, headers, client_ip, cookies)

        # Update reputation
        is_suspicious = analysis["is_suspicious"]
        self.reputation.record_request(client_ip, is_suspicious=is_suspicious)

        # Log the analysis
        self.access_logger.log(
            client_ip, method, path,
            "ANALYZED" if analysis["action"] == "allow" else analysis["action"].upper(),
            analysis["score"], analysis["risk_level"], analysis["action"],
            user_agent,
            "; ".join(f["details"] for f in analysis["factors"]) if analysis["factors"] else ""
        )

        # Take action based on risk level
        action = analysis["action"]

        if action == "allow":
            return False

        if action == "log":
            return False

        if action == "challenge":
            if self.config.get("protection.js_challenge", True):
                # Check if already verified
                verified_cookie = cookies.get(
                    self.config.get("js_challenge.cookie_name", "aegis_verified")
                )
                if verified_cookie:
                    return False

                # Generate and send challenge
                challenge_data = self.challenge.generate_challenge(client_ip)
                self._send_challenge_response(challenge_data["html"])
                return True
            return False

        if action in ("block", "block_and_ban"):
            reason = f"Risk score {analysis['score']} ({analysis['risk_level']})"
            self._send_block_response(403, reason)

            if action == "block_and_ban":
                self.reputation.ban_ip(client_ip)

            return True

        return False

    def _send_block_response(self, code: int, reason: str):
        """Send a block response to the client.

        Args:
            code: HTTP status code.
            reason: Block reason.
        """
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-AegisGuard", "blocked")
        self.send_header("X-AegisGuard-Reason", reason)
        self.end_headers()

        html = f"""<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><title>Access Denied - AegisGuard</title></head>
<body style="font-family:sans-serif;text-align:center;padding:50px;background:#1a1a2e;color:#fff;">
<h1>&#x1F6AB; Access Denied</h1>
<p>Your request has been blocked by AegisGuard.</p>
<p style="color:#888;font-size:14px;">Reason: {reason}</p>
<p style="color:#666;font-size:12px;margin-top:20px;">If you believe this is an error, please contact the site administrator.</p>
</body></html>"""
        self.wfile.write(html.encode("utf-8"))

    def _send_challenge_response(self, html: str):
        """Send a JavaScript challenge response.

        Args:
            html: Challenge HTML page.
        """
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("X-AegisGuard", "challenge")
        self.end_headers()
        self.wfile.write(html.encode("utf-8"))

    def _send_rate_limit_response(self):
        """Send a rate limit response."""
        self.send_response(429)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Retry-After", "60")
        self.send_header("X-AegisGuard", "rate_limited")
        self.end_headers()

        html = """<!DOCTYPE html>
<html>
<head><meta charset="UTF-8"><title>Too Many Requests - AegisGuard</title></head>
<body style="font-family:sans-serif;text-align:center;padding:50px;background:#1a1a2e;color:#fff;">
<h1>&#x23F0; Too Many Requests</h1>
<p>You have exceeded the rate limit. Please wait before trying again.</p>
</body></html>"""
        self.wfile.write(html.encode("utf-8"))

    def _proxy_request(self, method: str):
        """Proxy the request to the upstream server.

        Args:
            method: HTTP method.
        """
        try:
            # Read request body if present
            content_length = int(self.headers.get("Content-Length", 0))
            body = self.rfile.read(content_length) if content_length > 0 else None

            # Get path
            path = self.path

            # Create upstream connection
            conn = self._get_upstream_connection()

            # Prepare headers (remove hop-by-hop headers)
            proxy_headers = {}
            hop_by_hop = ["connection", "keep-alive", "proxy-authenticate",
                         "proxy-authorization", "te", "trailers",
                         "transfer-encoding", "upgrade"]

            for key, value in self._get_all_headers().items():
                if key.lower() not in hop_by_hop:
                    proxy_headers[key] = value

            # Add forwarding headers
            client_ip = self._get_client_ip()
            proxy_headers["X-Forwarded-For"] = client_ip
            proxy_headers["X-Real-IP"] = client_ip
            proxy_headers["X-AegisGuard"] = "proxied"

            # Forward request
            conn.request(method, path, body=body, headers=proxy_headers)
            response = conn.getresponse()

            # Send response status and headers
            self.send_response(response.status)

            for key, value in response.getheaders():
                if key.lower() not in hop_by_hop:
                    self.send_header(key, value)

            self.send_header("X-AegisGuard", "proxied")
            self.end_headers()

            # Stream response body
            data = response.read()
            self.wfile.write(data)

            conn.close()

        except (ConnectionRefusedError, socket.timeout, OSError) as e:
            self.send_response(502)
            self.send_header("Content-Type", "text/plain")
            self.end_headers()
            self.wfile.write(f"Bad Gateway: Upstream server unavailable. Error: {e}".encode())

    def do_GET(self):
        """Handle GET requests."""
        if not self._handle_protection("GET", self.path):
            self._proxy_request("GET")

    def do_POST(self):
        """Handle POST requests."""
        if not self._handle_protection("POST", self.path):
            self._proxy_request("POST")

    def do_PUT(self):
        """Handle PUT requests."""
        if not self._handle_protection("PUT", self.path):
            self._proxy_request("PUT")

    def do_DELETE(self):
        """Handle DELETE requests."""
        if not self._handle_protection("DELETE", self.path):
            self._proxy_request("DELETE")

    def do_PATCH(self):
        """Handle PATCH requests."""
        if not self._handle_protection("PATCH", self.path):
            self._proxy_request("PATCH")

    def do_HEAD(self):
        """Handle HEAD requests."""
        if not self._handle_protection("HEAD", self.path):
            self._proxy_request("HEAD")

    def do_OPTIONS(self):
        """Handle OPTIONS requests."""
        if not self._handle_protection("OPTIONS", self.path):
            self._proxy_request("OPTIONS")


class AegisGuardServer:
    """Main AegisGuard server that orchestrates all protection components."""

    def __init__(self, config_path: Optional[str] = None):
        """Initialize AegisGuard server.

        Args:
            config_path: Path to configuration file.
        """
        # Load configuration
        self.config = ConfigManager(config_path)

        # Initialize components
        self.analyzer = RequestAnalyzer(self.config.config)
        self.reputation = IPReputation(
            initial_score=self.config.get("ip_reputation.initial_score", 1.0),
            decay_rate=self.config.get("ip_reputation.decay_rate", 0.95),
            ban_threshold=self.config.get("ip_reputation.ban_threshold", 0.1),
            ban_duration=self.config.get("ip_reputation.ban_duration", 3600),
            max_entries=self.config.get("ip_reputation.max_entries", 10000),
        )
        self.rate_limiter = RateLimiter(
            requests_per_second=self.config.get("rate_limits.requests_per_second", 10),
            requests_per_minute=self.config.get("rate_limits.requests_per_minute", 60),
            burst_size=self.config.get("rate_limits.burst_size", 20),
            window_seconds=self.config.get("rate_limits.window_seconds", 60),
        )
        self.challenge = JSChallenge(
            cookie_name=self.config.get("js_challenge.cookie_name", "aegis_verified"),
            cookie_expiry=self.config.get("js_challenge.cookie_expiry", 86400),
            difficulty=self.config.get("js_challenge.difficulty", "medium"),
        )
        self.access_logger = AccessLogger(
            log_file=self.config.get("logging.file"),
            access_log=self.config.get("logging.access_log"),
            console=self.config.get("logging.console", True),
        )

        # Configure handler
        ProxyRequestHandler.config = self.config
        ProxyRequestHandler.analyzer = self.analyzer
        ProxyRequestHandler.reputation = self.reputation
        ProxyRequestHandler.rate_limiter = self.rate_limiter
        ProxyRequestHandler.challenge = self.challenge
        ProxyRequestHandler.access_logger = self.access_logger

        # Server instances
        self._server: Optional[http.server.HTTPServer] = None
        self._dashboard: Optional[DashboardServer] = None

    def start(self) -> None:
        """Start the AegisGuard server."""
        host = self.config.get("server.host", "0.0.0.0")
        port = self.config.get("server.port", 8080)

        # Validate configuration
        issues = self.config.validate()
        if issues:
            for issue in issues:
                print(f"\033[93m⚠ Configuration warning: {issue}\033[0m")

        # Start dashboard if enabled
        if self.config.get("dashboard.enabled", True):
            self._dashboard = DashboardServer(
                logger=self.access_logger,
                reputation=self.reputation,
                rate_limiter=self.rate_limiter,
                host=self.config.get("dashboard.host", "0.0.0.0"),
                port=self.config.get("dashboard.port", 8081),
                auth_enabled=self.config.get("dashboard.auth_enabled", False),
                username=self.config.get("dashboard.username", "admin"),
                password=self.config.get("dashboard.password", "aegisguard"),
                version=__version__,
            )
            self._dashboard.start()
            print(f"\033[96m📊 Dashboard: {self._dashboard.url}\033[0m")

        # Start proxy server
        self._server = http.server.HTTPServer((host, port), ProxyRequestHandler)
        print(f"\033[96m🛡️  AegisGuard v{__version__} running on {host}:{port}\033[0m")
        print(f"\033[96m🔗 Proxying to: {self.config.get('server.upstream')}\033[0m")
        print(f"\033[96m📋 Protection: JS Challenge={'✅' if self.config.get('protection.js_challenge') else '❌'} "
              f"Honeypot={'✅' if self.config.get('protection.honeypot') else '❌'} "
              f"Rate Limit={'✅' if self.config.get('protection.rate_limiting') else '❌'} "
              f"UA Filter={'✅' if self.config.get('protection.ua_filtering') else '❌'} "
              f"IP Reputation={'✅' if self.config.get('protection.ip_reputation') else '❌'}\033[0m")
        print(f"\033[90m   Press Ctrl+C to stop\033[0m")

        try:
            self._server.serve_forever()
        except KeyboardInterrupt:
            print("\n\033[93m🛑 Shutting down AegisGuard...\033[0m")
            self.stop()

    def stop(self) -> None:
        """Stop the AegisGuard server."""
        if self._dashboard:
            self._dashboard.stop()
        if self._server:
            self._server.shutdown()
        print("\033[92m✅ AegisGuard stopped.\033[0m")
