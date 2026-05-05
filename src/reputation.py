"""
IP Reputation Engine
IP 信誉评分引擎 - 自动衰减与黑名单管理
"""

import threading
import time
from collections import OrderedDict
from typing import Dict, Optional, Tuple


class IPReputation:
    """IP reputation scoring with automatic decay and ban management.

    Each IP has a reputation score from 0.0 (worst) to 1.0 (best).
    Scores decay over time and are affected by requests and violations.
    """

    def __init__(
        self,
        initial_score: float = 1.0,
        decay_rate: float = 0.95,
        ban_threshold: float = 0.1,
        ban_duration: int = 3600,
        max_entries: int = 10000,
    ):
        """Initialize IP reputation engine.

        Args:
            initial_score: Starting reputation score for new IPs.
            decay_rate: Score multiplier per decay cycle (0.0-1.0).
            ban_threshold: Score below which IPs get banned.
            ban_duration: Ban duration in seconds.
            max_entries: Maximum number of IPs to track.
        """
        self._initial_score = initial_score
        self._decay_rate = decay_rate
        self._ban_threshold = ban_threshold
        self._ban_duration = ban_duration
        self._max_entries = max_entries

        # IP -> (score, last_seen, ban_until)
        self._reputation: OrderedDict[str, Tuple[float, float, Optional[float]]] = OrderedDict()
        self._lock = threading.Lock()
        self._decay_interval = 60  # seconds
        self._last_decay = time.time()

    def get_score(self, ip: str) -> float:
        """Get current reputation score for an IP.

        Args:
            ip: IP address to check.

        Returns:
            Reputation score (0.0-1.0).
        """
        with self._lock:
            self._maybe_decay()
            if ip in self._reputation:
                score, _, ban_until = self._reputation[ip]
                if ban_until and time.time() < ban_until:
                    return 0.0
                return score
            return self._initial_score

    def is_banned(self, ip: str) -> bool:
        """Check if an IP is currently banned.

        Args:
            ip: IP address to check.

        Returns:
            True if IP is banned.
        """
        with self._lock:
            if ip in self._reputation:
                _, _, ban_until = self._reputation[ip]
                if ban_until and time.time() < ban_until:
                    return True
        return False

    def record_request(self, ip: str, is_suspicious: bool = False) -> float:
        """Record a request from an IP and update reputation.

        Args:
            ip: IP address making the request.
            is_suspicious: Whether the request was flagged as suspicious.

        Returns:
            Updated reputation score.
        """
        with self._lock:
            self._maybe_decay()
            now = time.time()

            if ip in self._reputation:
                score, last_seen, ban_until = self._reputation[ip]
                # Move to end (most recently used)
                self._reputation.move_to_end(ip)

                if ban_until and now < ban_until:
                    return 0.0

                if is_suspicious:
                    score *= 0.7  # Reduce score for suspicious activity
                else:
                    score = min(1.0, score + 0.01)  # Slight recovery for normal requests
            else:
                score = self._initial_score * (0.7 if is_suspicious else 1.0)
                # Evict oldest entry if at capacity
                if len(self._reputation) >= self._max_entries:
                    self._reputation.popitem(last=False)

            self._reputation[ip] = (score, now, None)

            # Auto-ban if below threshold
            if score < self._ban_threshold:
                self._reputation[ip] = (score, now, now + self._ban_duration)

            return score

    def ban_ip(self, ip: str, duration: Optional[int] = None) -> None:
        """Manually ban an IP address.

        Args:
            ip: IP address to ban.
            duration: Ban duration in seconds (None for default).
        """
        with self._lock:
            now = time.time()
            ban_until = now + (duration or self._ban_duration)
            if ip in self._reputation:
                score, last_seen, _ = self._reputation[ip]
                self._reputation[ip] = (0.0, last_seen, ban_until)
            else:
                self._reputation[ip] = (0.0, now, ban_until)

    def unban_ip(self, ip: str) -> None:
        """Remove ban from an IP address.

        Args:
            ip: IP address to unban.
        """
        with self._lock:
            if ip in self._reputation:
                score, last_seen, _ = self._reputation[ip]
                self._reputation[ip] = (self._initial_score * 0.5, last_seen, None)

    def _maybe_decay(self) -> None:
        """Apply score decay if enough time has passed."""
        now = time.time()
        if now - self._last_decay >= self._decay_interval:
            self._last_decay = now
            ips_to_remove = []
            for ip, (score, last_seen, ban_until) in self._reputation.items():
                # Skip banned IPs
                if ban_until and now < ban_until:
                    continue
                # Decay score
                new_score = score * self._decay_rate
                self._reputation[ip] = (new_score, last_seen, ban_until)
                # Remove IPs that haven't been seen in a while and have low scores
                if now - last_seen > 3600 and new_score < 0.05:
                    ips_to_remove.append(ip)
            for ip in ips_to_remove:
                del self._reputation[ip]

    def get_stats(self) -> Dict:
        """Get reputation engine statistics.

        Returns:
            Dictionary with statistics.
        """
        with self._lock:
            total = len(self._reputation)
            banned = sum(
                1 for _, (_, _, ban_until) in self._reputation.items()
                if ban_until and time.time() < ban_until
            )
            scores = [score for score, _, ban_until in self._reputation.values()
                      if not (ban_until and time.time() < ban_until)]

            return {
                "total_tracked": total,
                "banned_count": banned,
                "avg_score": sum(scores) / len(scores) if scores else 1.0,
                "min_score": min(scores) if scores else 1.0,
                "max_score": max(scores) if scores else 1.0,
                "low_reputation_count": sum(1 for s in scores if s < 0.3),
                "medium_reputation_count": sum(1 for s in scores if 0.3 <= s < 0.6),
                "high_reputation_count": sum(1 for s in scores if s >= 0.6),
            }

    def get_top_offenders(self, limit: int = 10) -> list:
        """Get IPs with lowest reputation scores.

        Args:
            limit: Maximum number of results.

        Returns:
            List of (ip, score, is_banned) tuples.
        """
        with self._lock:
            now = time.time()
            entries = []
            for ip, (score, last_seen, ban_until) in self._reputation.items():
                is_banned = ban_until is not None and now < ban_until
                entries.append((ip, score, is_banned, last_seen))
            entries.sort(key=lambda x: x[1])
            return [
                {"ip": ip, "score": round(score, 3), "banned": banned, "last_seen": last_seen}
                for ip, score, banned, last_seen in entries[:limit]
            ]

    def clear(self) -> None:
        """Clear all reputation data."""
        with self._lock:
            self._reputation.clear()
