#!/usr/bin/env python3
"""
AegisGuard - Lightweight AI Crawler Intelligent Protection Engine
轻量级 AI 爬虫智能防护引擎

Usage:
    python -m src.cli [command] [options]

Commands:
    start       Start the AegisGuard proxy server
    test        Run protection tests
    config      Manage configuration
    stats       Show protection statistics
    version     Show version info
"""

import argparse
import json
import os
import sys
import threading
import time
from http.server import HTTPServer, BaseHTTPRequestHandler

# Add src to path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src import __version__
from src.config import ConfigManager
from src.server import AegisGuardServer
from src.analyzer import RequestAnalyzer
from src.reputation import IPReputation
from src.ratelimit import RateLimiter
from src.challenge import JSChallenge
from src.logger import AccessLogger


def cmd_start(args):
    """Start the AegisGuard server."""
    print(f"""
╔══════════════════════════════════════════════════════╗
║           🛡️  AegisGuard v{__version__}                 ║
║   Lightweight AI Crawler Protection Engine           ║
║   轻量级 AI 爬虫智能防护引擎                         ║
╚══════════════════════════════════════════════════════╝
""")

    config_path = args.config if hasattr(args, 'config') and args.config else None
    server = AegisGuardServer(config_path)
    server.start()


def cmd_test(args):
    """Run protection tests with a built-in test server."""
    print(f"""
╔══════════════════════════════════════════════════════╗
║           🧪 AegisGuard Test Mode                   ║
╚══════════════════════════════════════════════════════╝
""")

    # Create a simple upstream test server
    class TestHandler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<h1>Test Server - Hello World!</h1>")

        def log_message(self, format, *args):
            pass

    # Start test upstream server
    test_server = HTTPServer(("127.0.0.1", 9999), TestHandler)
    test_thread = threading.Thread(target=test_server.serve_forever, daemon=True)
    test_thread.start()
    print("✅ Test upstream server started on http://127.0.0.1:9999")

    # Create test config
    test_config = ConfigManager()
    test_config.set("server.port", 8888)
    test_config.set("server.upstream", "http://127.0.0.1:9999")
    test_config.set("dashboard.enabled", True)
    test_config.set("dashboard.port", 8889)
    test_config.set("protection.js_challenge", True)
    test_config.set("protection.honeypot", True)
    test_config.set("protection.rate_limiting", True)

    # Start AegisGuard
    server = AegisGuardServer.__new__(AegisGuardServer)
    server.config = test_config
    server.analyzer = RequestAnalyzer(test_config.config)
    server.reputation = IPReputation()
    server.rate_limiter = RateLimiter()
    server.challenge = JSChallenge()
    server.access_logger = AccessLogger(console=True)

    from src.server import ProxyRequestHandler, DashboardServer
    ProxyRequestHandler.config = test_config
    ProxyRequestHandler.analyzer = server.analyzer
    ProxyRequestHandler.reputation = server.reputation
    ProxyRequestHandler.rate_limiter = server.rate_limiter
    ProxyRequestHandler.challenge = server.challenge
    ProxyRequestHandler.access_logger = server.access_logger

    server._dashboard = DashboardServer(
        logger=server.access_logger,
        reputation=server.reputation,
        rate_limiter=server.rate_limiter,
        port=8889,
        version=__version__,
    )
    server._dashboard.start()

    server._server = HTTPServer(("127.0.0.1", 8888), ProxyRequestHandler)

    print(f"🛡️  AegisGuard test server: http://127.0.0.1:8888")
    print(f"📊 Dashboard: http://127.0.0.1:8889")
    print()
    print("Run these tests in another terminal:")
    print("  curl http://127.0.0.1:8888/                    # Normal request (should be challenged)")
    print("  curl -A 'GPTBot' http://127.0.0.1:8888/        # AI crawler (should be blocked)")
    print("  curl -A 'curl/7.0' http://127.0.0.1:8888/      # Non-browser client")
    print("  curl http://127.0.0.1:8888/hidden/link         # Honeypot (should be blocked)")
    print()

    try:
        server._server.serve_forever()
    except KeyboardInterrupt:
        test_server.shutdown()
        print("\n🛑 Test servers stopped.")


def cmd_config(args):
    """Manage configuration."""
    if args.action == "show":
        config = ConfigManager(args.config)
        print(json.dumps(config.config, indent=2, ensure_ascii=False))
    elif args.action == "init":
        config = ConfigManager()
        output_path = args.output or "aegisguard.json"
        config.save(output_path)
        print(f"✅ Configuration saved to {output_path}")
    elif args.action == "validate":
        config = ConfigManager(args.config)
        issues = config.validate()
        if issues:
            print("❌ Configuration issues found:")
            for issue in issues:
                print(f"  - {issue}")
        else:
            print("✅ Configuration is valid!")


def cmd_stats(args):
    """Show protection statistics."""
    # This requires a running server, so we show a demo
    print("""
╔══════════════════════════════════════════════════════╗
║           📊 AegisGuard Statistics                  ║
╚══════════════════════════════════════════════════════╝

To view live statistics, start AegisGuard and access:
  → Dashboard: http://localhost:8081
  → API:       http://localhost:8081/api/stats
  → Health:    http://localhost:8081/api/health
""")


def cmd_version(args):
    """Show version information."""
    print(f"""
╔══════════════════════════════════════════════════════╗
║           🛡️  AegisGuard v{__version__}                 ║
║   Lightweight AI Crawler Protection Engine           ║
║   轻量级 AI 爬虫智能防护引擎                         ║
╠══════════════════════════════════════════════════════╣
║   Python:  {sys.version.split()[0]:<40s}║
║   Author:  gitstq                                     ║
║   License: MIT                                        ║
╚══════════════════════════════════════════════════════╝
""")


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        prog="aegisguard",
        description="🛡️ AegisGuard - Lightweight AI Crawler Intelligent Protection Engine",
    )
    parser.add_argument("-v", "--version", action="version", version=f"AegisGuard v{__version__}")

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # Start command
    start_parser = subparsers.add_parser("start", help="Start AegisGuard proxy server")
    start_parser.add_argument("-c", "--config", help="Path to configuration file")
    start_parser.set_defaults(func=cmd_start)

    # Test command
    test_parser = subparsers.add_parser("test", help="Run protection tests")
    test_parser.set_defaults(func=cmd_test)

    # Config command
    config_parser = subparsers.add_parser("config", help="Manage configuration")
    config_parser.add_argument("action", choices=["show", "init", "validate"], help="Config action")
    config_parser.add_argument("-c", "--config", help="Path to configuration file")
    config_parser.add_argument("-o", "--output", help="Output file path (for init)")
    config_parser.set_defaults(func=cmd_config)

    # Stats command
    stats_parser = subparsers.add_parser("stats", help="Show statistics")
    stats_parser.set_defaults(func=cmd_stats)

    # Version command
    version_parser = subparsers.add_parser("version", help="Show version info")
    version_parser.set_defaults(func=cmd_version)

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        return

    args.func(args)


if __name__ == "__main__":
    main()
