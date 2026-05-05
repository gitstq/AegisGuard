"""
Access Logger & Statistics
访问日志与统计引擎
"""

import json
import os
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Dict, List, Optional


class AccessLogger:
    """Thread-safe access logger with statistics tracking and multi-format output."""

    def __init__(
        self,
        log_file: Optional[str] = None,
        access_log: Optional[str] = None,
        max_entries: int = 10000,
        console: bool = True,
    ):
        """Initialize access logger.

        Args:
            log_file: Path to main log file.
            access_log: Path to access log file.
            max_entries: Maximum entries to keep in memory.
            console: Whether to print to console.
        """
        self._log_file = log_file
        self._access_log = access_log
        self._max_entries = max_entries
        self._console = console
        self._lock = threading.Lock()

        # In-memory log storage
        self._entries: deque = deque(maxlen=max_entries)

        # Statistics counters
        self._stats = {
            "total_requests": 0,
            "allowed": 0,
            "blocked": 0,
            "challenged": 0,
            "banned": 0,
            "ai_crawlers_detected": 0,
            "honeypot_triggers": 0,
        }

        # Per-IP statistics
        self._ip_stats: Dict[str, Dict] = defaultdict(lambda: {
            "requests": 0,
            "blocked": 0,
            "last_seen": 0,
            "risk_scores": deque(maxlen=100),
        })

        # Top blocked paths
        self._blocked_paths: Dict[str, int] = defaultdict(int)

        # Timeline for dashboard
        self._timeline: deque = deque(maxlen=3600)

        # Ensure log directories exist
        for log_path in [log_file, access_log]:
            if log_path:
                log_dir = os.path.dirname(log_path)
                if log_dir:
                    os.makedirs(log_dir, exist_ok=True)

    def log(
        self,
        client_ip: str,
        method: str,
        path: str,
        status: str,
        risk_score: float,
        risk_level: str,
        action: str,
        user_agent: str = "",
        reason: str = "",
    ) -> None:
        """Log an access event.

        Args:
            client_ip: Client IP address.
            method: HTTP method.
            path: Request path.
            status: Response status.
            risk_score: Risk score.
            risk_level: Risk level.
            action: Action taken.
            user_agent: User-Agent string.
            reason: Reason for action.
        """
        now = time.time()
        timestamp = datetime.now(timezone.utc).isoformat()

        entry = {
            "timestamp": timestamp,
            "client_ip": client_ip,
            "method": method,
            "path": path,
            "status": status,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "action": action,
            "user_agent": user_agent[:200],
            "reason": reason,
        }

        with self._lock:
            self._entries.append(entry)
            self._stats["total_requests"] += 1

            # Update action counters
            if action == "allow":
                self._stats["allowed"] += 1
            elif action == "block":
                self._stats["blocked"] += 1
                self._blocked_paths[path] += 1
            elif action == "challenge":
                self._stats["challenged"] += 1
            elif action in ("ban", "block_and_ban"):
                self._stats["banned"] += 1

            if risk_level in ("high", "critical"):
                self._stats["ai_crawlers_detected"] += 1

            if "honeypot" in reason.lower():
                self._stats["honeypot_triggers"] += 1

            # Update IP stats
            self._ip_stats[client_ip]["requests"] += 1
            self._ip_stats[client_ip]["last_seen"] = now
            self._ip_stats[client_ip]["risk_scores"].append(risk_score)
            if action in ("block", "block_and_ban", "ban"):
                self._ip_stats[client_ip]["blocked"] += 1

            # Timeline entry (per-minute aggregation)
            minute_key = int(now // 60)
            self._timeline.append({
                "time": minute_key,
                "action": action,
            })

        # Write to files
        log_line = (
            f"[{timestamp}] {client_ip} {method} {path} -> "
            f"{status} (risk={risk_score:.2f}, level={risk_level}, action={action}) "
            f"{reason}"
        )

        if self._console:
            # Color-coded console output
            colors = {
                "allow": "\033[92m",      # Green
                "log": "\033[94m",         # Blue
                "challenge": "\033[93m",   # Yellow
                "block": "\033[91m",       # Red
                "block_and_ban": "\033[91m",  # Red
                "ban": "\033[91m",         # Red
            }
            color = colors.get(action, "\033[0m")
            reset = "\033[0m"
            print(f"{color}{log_line}{reset}")

        if self._log_file:
            self._write_log(self._log_file, log_line)

        if self._access_log:
            access_line = (
                f'{client_ip} - - [{timestamp}] "{method} {path}" '
                f'{status} risk={risk_score:.2f} ua="{user_agent[:100]}"'
            )
            self._write_log(self._access_log, access_line)

    def _write_log(self, filepath: str, line: str) -> None:
        """Write a line to a log file.

        Args:
            filepath: Log file path.
            line: Log line to write.
        """
        try:
            with open(filepath, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except (IOError, OSError):
            pass

    def get_stats(self) -> Dict:
        """Get comprehensive statistics.

        Returns:
            Dictionary with all statistics.
        """
        with self._lock:
            total = max(1, self._stats["total_requests"])

            # Calculate timeline data (requests per minute for last 60 minutes)
            now = time.time()
            timeline_data = defaultdict(lambda: {"total": 0, "blocked": 0})
            for entry in self._timeline:
                if now - entry["time"] * 60 < 3600:
                    key = entry["time"]
                    timeline_data[key]["total"] += 1
                    if entry["action"] in ("block", "block_and_ban", "ban"):
                        timeline_data[key]["blocked"] += 1

            # Top blocked paths
            top_blocked = sorted(
                self._blocked_paths.items(),
                key=lambda x: x[1],
                reverse=True
            )[:10]

            # Top suspicious IPs
            top_ips = sorted(
                self._ip_stats.items(),
                key=lambda x: x[1]["blocked"],
                reverse=True
            )[:10]

            return {
                "summary": {
                    **self._stats,
                    "block_rate": round(self._stats["blocked"] / total * 100, 2),
                    "challenge_rate": round(self._stats["challenged"] / total * 100, 2),
                },
                "timeline": dict(list(timeline_data.items())[-60:]),
                "top_blocked_paths": [{"path": p, "count": c} for p, c in top_blocked],
                "top_suspicious_ips": [
                    {
                        "ip": ip,
                        "requests": stats["requests"],
                        "blocked": stats["blocked"],
                        "avg_risk": round(
                            sum(stats["risk_scores"]) / len(stats["risk_scores"]), 3
                        ) if stats["risk_scores"] else 0,
                    }
                    for ip, stats in top_ips
                ],
                "recent_entries": list(self._entries)[-20:],
            }

    def get_stats_json(self) -> str:
        """Get statistics as JSON string.

        Returns:
            JSON string with statistics.
        """
        return json.dumps(self.get_stats(), indent=2, ensure_ascii=False, default=str)

    def export_markdown(self) -> str:
        """Export statistics as Markdown report.

        Returns:
            Markdown formatted report.
        """
        stats = self.get_stats()
        summary = stats["summary"]

        md = f"""# AegisGuard Protection Report

**Generated:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}

## Summary

| Metric | Value |
|--------|-------|
| Total Requests | {summary['total_requests']} |
| Allowed | {summary['allowed']} |
| Blocked | {summary['blocked']} ({summary['block_rate']}%) |
| Challenged | {summary['challenged']} ({summary['challenge_rate']}%) |
| Banned | {summary['banned']} |
| AI Crawlers Detected | {summary['ai_crawlers_detected']} |
| Honeypot Triggers | {summary['honeypot_triggers']} |

## Top Blocked Paths

| Path | Count |
|------|-------|
"""
        for item in stats["top_blocked_paths"]:
            md += f"| `{item['path']}` | {item['count']} |\n"

        md += "\n## Top Suspicious IPs\n\n"
        md += "| IP | Requests | Blocked | Avg Risk |\n"
        md += "|-----|----------|---------|----------|\n"
        for item in stats["top_suspicious_ips"]:
            md += f"| `{item['ip']}` | {item['requests']} | {item['blocked']} | {item['avg_risk']} |\n"

        return md

    def clear(self) -> None:
        """Clear all log data and statistics."""
        with self._lock:
            self._entries.clear()
            self._timeline.clear()
            self._stats = {k: 0 for k in self._stats}
            self._ip_stats.clear()
            self._blocked_paths.clear()
