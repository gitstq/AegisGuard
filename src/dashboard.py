"""
Web Dashboard
Web 统计仪表盘
"""

import json
import threading
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .logger import AccessLogger
    from .reputation import IPReputation
    from .ratelimit import RateLimiter


class DashboardHandler(BaseHTTPRequestHandler):
    """HTTP request handler for the AegisGuard dashboard."""

    logger: "AccessLogger" = None  # type: ignore
    reputation: "IPReputation" = None  # type: ignore
    rate_limiter: "RateLimiter" = None  # type: ignore
    auth_enabled: bool = False
    auth_username: str = "admin"
    auth_password: str = "aegisguard"
    version: str = "1.0.0"

    def log_message(self, format, *args):
        """Suppress default logging."""
        pass

    def do_GET(self):
        """Handle GET requests."""
        # Authentication check
        if self.auth_enabled and not self._check_auth():
            self._send_response(401, {"error": "Unauthorized"})
            return

        if self.path == "/" or self.path == "/index.html":
            self._serve_dashboard()
        elif self.path == "/api/stats":
            self._serve_stats()
        elif self.path == "/api/reputation":
            self._serve_reputation()
        elif self.path == "/api/health":
            self._serve_health()
        else:
            self._send_response(404, {"error": "Not found"})

    def _check_auth(self) -> bool:
        """Check HTTP Basic authentication.

        Returns:
            True if authentication is valid.
        """
        import base64
        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Basic "):
            return False

        try:
            decoded = base64.b64decode(auth_header[6:]).decode()
            username, password = decoded.split(":", 1)
            return username == self.auth_username and password == self.auth_password
        except Exception:
            return False

    def _serve_dashboard(self):
        """Serve the main dashboard HTML."""
        html = self._get_dashboard_html()
        self._send_html(200, html)

    def _serve_stats(self):
        """Serve statistics as JSON."""
        if self.logger:
            stats = self.logger.get_stats()
            self._send_response(200, stats)
        else:
            self._send_response(503, {"error": "Logger not available"})

    def _serve_reputation(self):
        """Serve IP reputation data as JSON."""
        if self.reputation:
            data = {
                "stats": self.reputation.get_stats(),
                "top_offenders": self.reputation.get_top_offenders(20),
            }
            self._send_response(200, data)
        else:
            self._send_response(503, {"error": "Reputation engine not available"})

    def _serve_health(self):
        """Serve health check endpoint."""
        self._send_response(200, {
            "status": "healthy",
            "version": self.version,
        })

    def _send_response(self, code: int, data: dict):
        """Send JSON response.

        Args:
            code: HTTP status code.
            data: Response data dictionary.
        """
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        self.wfile.write(json.dumps(data, default=str, ensure_ascii=False).encode())

    def _send_html(self, code: int, html: str):
        """Send HTML response.

        Args:
            code: HTTP status code.
            html: HTML content.
        """
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(html.encode("utf-8"))

    def _get_dashboard_html(self) -> str:
        """Generate dashboard HTML.

        Returns:
            HTML string for the dashboard.
        """
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>AegisGuard Dashboard</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: #0a0a1a;
            color: #e0e0f0;
            min-height: 100vh;
        }}
        .header {{
            background: linear-gradient(135deg, #1a1a3e, #2d1b69);
            padding: 20px 30px;
            border-bottom: 1px solid #333;
            display: flex;
            justify-content: space-between;
            align-items: center;
        }}
        .header h1 {{
            font-size: 24px;
            background: linear-gradient(90deg, #6c63ff, #e91e63);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
        }}
        .header .version {{
            font-size: 12px;
            color: #888;
            background: #1a1a2e;
            padding: 4px 10px;
            border-radius: 12px;
        }}
        .container {{
            max-width: 1400px;
            margin: 0 auto;
            padding: 20px;
        }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }}
        .stat-card {{
            background: #1a1a2e;
            border-radius: 12px;
            padding: 20px;
            border: 1px solid #2a2a4e;
            transition: transform 0.2s;
        }}
        .stat-card:hover {{ transform: translateY(-2px); }}
        .stat-card .label {{
            font-size: 12px;
            color: #888;
            text-transform: uppercase;
            letter-spacing: 1px;
            margin-bottom: 8px;
        }}
        .stat-card .value {{
            font-size: 32px;
            font-weight: 700;
        }}
        .stat-card.green .value {{ color: #4caf50; }}
        .stat-card.red .value {{ color: #f44336; }}
        .stat-card.yellow .value {{ color: #ff9800; }}
        .stat-card.blue .value {{ color: #2196f3; }}
        .stat-card.purple .value {{ color: #9c27b0; }}
        .stat-card.cyan .value {{ color: #00bcd4; }}
        .section {{
            background: #1a1a2e;
            border-radius: 12px;
            padding: 20px;
            border: 1px solid #2a2a4e;
            margin-bottom: 20px;
        }}
        .section h2 {{
            font-size: 16px;
            margin-bottom: 16px;
            color: #b0b0d0;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
        }}
        th, td {{
            padding: 10px 12px;
            text-align: left;
            border-bottom: 1px solid #2a2a4e;
            font-size: 13px;
        }}
        th {{ color: #888; font-weight: 600; }}
        td {{ color: #d0d0e0; }}
        .badge {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 10px;
            font-size: 11px;
            font-weight: 600;
        }}
        .badge.block {{ background: #f4433633; color: #f44336; }}
        .badge.challenge {{ background: #ff980033; color: #ff9800; }}
        .badge.allow {{ background: #4caf5033; color: #4caf50; }}
        .badge.ban {{ background: #9c27b033; color: #9c27b0; }}
        .risk-bar {{
            height: 6px;
            background: #2a2a4e;
            border-radius: 3px;
            overflow: hidden;
        }}
        .risk-bar .fill {{
            height: 100%;
            border-radius: 3px;
            transition: width 0.3s;
        }}
        .refresh-info {{
            text-align: center;
            color: #666;
            font-size: 12px;
            margin-top: 10px;
        }}
        code {{
            background: #2a2a4e;
            padding: 2px 6px;
            border-radius: 4px;
            font-size: 12px;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>&#x1F6E1; AegisGuard Dashboard</h1>
        <span class="version">v{self.version}</span>
    </div>
    <div class="container">
        <div class="stats-grid" id="statsGrid">
            <div class="stat-card blue">
                <div class="label">Total Requests</div>
                <div class="value" id="totalRequests">-</div>
            </div>
            <div class="stat-card green">
                <div class="label">Allowed</div>
                <div class="value" id="allowed">-</div>
            </div>
            <div class="stat-card red">
                <div class="label">Blocked</div>
                <div class="value" id="blocked">-</div>
            </div>
            <div class="stat-card yellow">
                <div class="label">Challenged</div>
                <div class="value" id="challenged">-</div>
            </div>
            <div class="stat-card purple">
                <div class="label">AI Crawlers</div>
                <div class="value" id="aiCrawlers">-</div>
            </div>
            <div class="stat-card cyan">
                <div class="label">Banned IPs</div>
                <div class="value" id="bannedIPs">-</div>
            </div>
        </div>

        <div class="section">
            <h2>&#x1F4CA; Recent Activity</h2>
            <table>
                <thead>
                    <tr>
                        <th>Time</th>
                        <th>IP</th>
                        <th>Method</th>
                        <th>Path</th>
                        <th>Risk</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody id="recentTable"></tbody>
            </table>
        </div>

        <div class="section">
            <h2>&#x26A0; Top Suspicious IPs</h2>
            <table>
                <thead>
                    <tr>
                        <th>IP</th>
                        <th>Requests</th>
                        <th>Blocked</th>
                        <th>Avg Risk</th>
                        <th>Reputation</th>
                    </tr>
                </thead>
                <tbody id="ipTable"></tbody>
            </table>
        </div>

        <div class="section">
            <h2>&#x1F6AB; Top Blocked Paths</h2>
            <table>
                <thead>
                    <tr><th>Path</th><th>Count</th></tr>
                </thead>
                <tbody id="pathTable"></tbody>
            </table>
        </div>

        <div class="refresh-info">Auto-refreshing every 5 seconds</div>
    </div>

    <script>
        function getRiskColor(score) {{
            if (score >= 0.8) return '#f44336';
            if (score >= 0.6) return '#ff9800';
            if (score >= 0.3) return '#ffeb3b';
            return '#4caf50';
        }}

        function getActionBadge(action) {{
            const cls = action === 'block' || action === 'block_and_ban' ? 'block' :
                        action === 'challenge' ? 'challenge' :
                        action === 'ban' ? 'ban' : 'allow';
            return '<span class="badge ' + cls + '">' + action + '</span>';
        }}

        function updateDashboard() {{
            fetch('/api/stats')
                .then(r => r.json())
                .then(data => {{
                    const s = data.summary;
                    document.getElementById('totalRequests').textContent = s.total_requests;
                    document.getElementById('allowed').textContent = s.allowed;
                    document.getElementById('blocked').textContent = s.blocked;
                    document.getElementById('challenged').textContent = s.challenged;
                    document.getElementById('aiCrawlers').textContent = s.ai_crawlers_detected;
                    document.getElementById('bannedIPs').textContent = s.banned;

                    // Recent entries
                    const recent = (data.recent_entries || []).reverse().slice(0, 20);
                    document.getElementById('recentTable').innerHTML = recent.map(e => {{
                        const time = e.timestamp ? e.timestamp.split('T')[1].split('.')[0] : '-';
                        const color = getRiskColor(e.risk_score);
                        return '<tr>' +
                            '<td>' + time + '</td>' +
                            '<td><code>' + e.client_ip + '</code></td>' +
                            '<td>' + e.method + '</td>' +
                            '<td>' + e.path + '</td>' +
                            '<td><div class="risk-bar"><div class="fill" style="width:' +
                                (e.risk_score * 100) + '%;background:' + color + '"></div></div>' +
                                ' ' + e.risk_score.toFixed(2) + '</td>' +
                            '<td>' + getActionBadge(e.action) + '</td>' +
                            '</tr>';
                    }}).join('');

                    // Top IPs
                    document.getElementById('ipTable').innerHTML =
                        (data.top_suspicious_ips || []).map(ip => {{
                            const color = getRiskColor(ip.avg_risk);
                            return '<tr>' +
                                '<td><code>' + ip.ip + '</code></td>' +
                                '<td>' + ip.requests + '</td>' +
                                '<td>' + ip.blocked + '</td>' +
                                '<td><div class="risk-bar"><div class="fill" style="width:' +
                                    (ip.avg_risk * 100) + '%;background:' + color + '"></div></div>' +
                                    ' ' + ip.avg_risk.toFixed(3) + '</td>' +
                                '<td>-</td></tr>';
                        }}).join('');

                    // Top blocked paths
                    document.getElementById('pathTable').innerHTML =
                        (data.top_blocked_paths || []).map(p =>
                            '<tr><td><code>' + p.path + '</code></td><td>' + p.count + '</td></tr>'
                        ).join('');
                }})
                .catch(err => console.error('Dashboard update error:', err));
        }}

        updateDashboard();
        setInterval(updateDashboard, 5000);
    </script>
</body>
</html>"""


class DashboardServer:
    """Dashboard web server for AegisGuard."""

    def __init__(
        self,
        logger: "AccessLogger",
        reputation: "IPReputation" = None,
        rate_limiter: "RateLimiter" = None,
        host: str = "0.0.0.0",
        port: int = 8081,
        auth_enabled: bool = False,
        username: str = "admin",
        password: str = "aegisguard",
        version: str = "1.0.0",
    ):
        """Initialize dashboard server.

        Args:
            logger: Access logger instance.
            reputation: IP reputation engine instance.
            rate_limiter: Rate limiter instance.
            host: Server host.
            port: Server port.
            auth_enabled: Whether to enable authentication.
            username: Dashboard username.
            password: Dashboard password.
            version: AegisGuard version.
        """
        self._host = host
        self._port = port
        self._server: Optional[HTTPServer] = None
        self._thread: Optional[threading.Thread] = None

        # Configure handler
        DashboardHandler.logger = logger
        DashboardHandler.reputation = reputation
        DashboardHandler.rate_limiter = rate_limiter
        DashboardHandler.auth_enabled = auth_enabled
        DashboardHandler.auth_username = username
        DashboardHandler.auth_password = password
        DashboardHandler.version = version

    def start(self) -> None:
        """Start the dashboard server in a background thread."""
        self._server = HTTPServer((self._host, self._port), DashboardHandler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Stop the dashboard server."""
        if self._server:
            self._server.shutdown()
            self._server = None

    @property
    def url(self) -> str:
        """Get dashboard URL."""
        return f"http://{self._host}:{self._port}"
