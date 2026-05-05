"""
Rate Limiter Engine
速率限制引擎 - 滑动窗口限流
"""

import threading
import time
from collections import defaultdict
from typing import Dict, Optional, Tuple


class SlidingWindowCounter:
    """Sliding window rate limiter using counter-based approach."""

    def __init__(self, window_seconds: int = 60, max_requests: int = 60):
        """Initialize sliding window counter.

        Args:
            window_seconds: Time window in seconds.
            max_requests: Maximum requests allowed in window.
        """
        self._window = window_seconds
        self._max_requests = max_requests
        self._counters: Dict[str, list] = defaultdict(list)
        self._lock = threading.Lock()

    def is_allowed(self, key: str) -> Tuple[bool, int]:
        """Check if a request is allowed under rate limit.

        Args:
            key: Rate limit key (usually IP address).

        Returns:
            Tuple of (is_allowed, remaining_requests).
        """
        now = time.time()
        cutoff = now - self._window

        with self._lock:
            # Clean old entries
            if key in self._counters:
                self._counters[key] = [
                    ts for ts in self._counters[key] if ts > cutoff
                ]

            current_count = len(self._counters[key])

            if current_count >= self._max_requests:
                return False, 0

            self._counters[key].append(now)
            return True, self._max_requests - current_count - 1

    def get_count(self, key: str) -> int:
        """Get current request count for a key.

        Args:
            key: Rate limit key.

        Returns:
            Current request count in the window.
        """
        now = time.time()
        cutoff = now - self._window

        with self._lock:
            if key in self._counters:
                self._counters[key] = [
                    ts for ts in self._counters[key] if ts > cutoff
                ]
                return len(self._counters[key])
            return 0

    def reset(self, key: str) -> None:
        """Reset rate limit for a key.

        Args:
            key: Rate limit key.
        """
        with self._lock:
            if key in self._counters:
                del self._counters[key]


class RateLimiter:
    """Multi-level rate limiter combining multiple strategies."""

    def __init__(
        self,
        requests_per_second: int = 10,
        requests_per_minute: int = 60,
        burst_size: int = 20,
        window_seconds: int = 60,
    ):
        """Initialize multi-level rate limiter.

        Args:
            requests_per_second: Max requests per second per IP.
            requests_per_minute: Max requests per minute per IP.
            burst_size: Max burst requests allowed.
            window_seconds: Time window for rate calculation.
        """
        self._rps = SlidingWindowCounter(window_seconds=1, max_requests=requests_per_second)
        self._rpm = SlidingWindowCounter(window_seconds=60, max_requests=requests_per_minute)
        self._burst = SlidingWindowCounter(window_seconds=window_seconds, max_requests=burst_size)
        self._config = {
            "requests_per_second": requests_per_second,
            "requests_per_minute": requests_per_minute,
            "burst_size": burst_size,
            "window_seconds": window_seconds,
        }

    def check(self, ip: str) -> Tuple[bool, str, int]:
        """Check if request from IP is allowed.

        Args:
            ip: Client IP address.

        Returns:
            Tuple of (is_allowed, reason, remaining).
        """
        # Check per-second limit
        allowed, remaining = self._rps.is_allowed(ip)
        if not allowed:
            return False, "rate_limit_per_second", 0

        # Check per-minute limit
        allowed, remaining = self._rpm.is_allowed(ip)
        if not allowed:
            return False, "rate_limit_per_minute", 0

        # Check burst limit
        allowed, remaining = self._burst.is_allowed(ip)
        if not allowed:
            return False, "burst_limit", 0

        return True, "ok", remaining

    def get_stats(self, ip: str) -> Dict:
        """Get rate limit statistics for an IP.

        Args:
            ip: Client IP address.

        Returns:
            Dictionary with rate limit stats.
        """
        return {
            "ip": ip,
            "requests_per_second": self._rps.get_count(ip),
            "requests_per_minute": self._rpm.get_count(ip),
            "burst_count": self._burst.get_count(ip),
            "limits": self._config,
        }

    def reset(self, ip: str) -> None:
        """Reset all rate limits for an IP.

        Args:
            ip: Client IP address.
        """
        self._rps.reset(ip)
        self._rpm.reset(ip)
        self._burst.reset(ip)

    def cleanup(self) -> None:
        """Clean up expired entries."""
        # SlidingWindowCounter auto-cleans on access
        pass
