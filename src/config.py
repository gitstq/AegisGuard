"""
Configuration Manager
配置管理器 - YAML 驱动的灵活规则引擎
"""

import json
import os
import re
from typing import Any, Dict, List, Optional


class ConfigManager:
    """Manages AegisGuard configuration with YAML-like support and environment variable overrides."""

    DEFAULT_CONFIG = {
        "server": {
            "host": "0.0.0.0",
            "port": 8080,
            "upstream": "http://localhost:3000",
            "ssl_enabled": False,
            "ssl_cert": None,
            "ssl_key": None,
        },
        "protection": {
            "enabled": True,
            "js_challenge": True,
            "honeypot": True,
            "rate_limiting": True,
            "ip_reputation": True,
            "ua_filtering": True,
            "behavior_analysis": True,
        },
        "rate_limits": {
            "requests_per_second": 10,
            "requests_per_minute": 60,
            "burst_size": 20,
            "window_seconds": 60,
        },
        "risk_scoring": {
            "low_threshold": 0.3,
            "medium_threshold": 0.6,
            "high_threshold": 0.8,
            "critical_threshold": 0.95,
            "action": {
                "low": "log",
                "medium": "challenge",
                "high": "block",
                "critical": "block_and_ban",
            },
        },
        "whitelist": {
            "paths": ["/robots.txt", "/favicon.ico", "/sitemap.xml"],
            "user_agents": [],
            "ip_addresses": ["127.0.0.1", "::1"],
            "networks": [],
        },
        "blacklist": {
            "user_agents": [],
            "ip_addresses": [],
            "networks": [],
        },
        "js_challenge": {
            "cookie_name": "aegis_verified",
            "cookie_expiry": 86400,
            "difficulty": "medium",
            "template": "auto",
        },
        "honeypot": {
            "enabled": True,
            "link_prefix": "/hidden/",
            "trap_paths": ["/hidden/link", "/secret/admin"],
            "ban_on_trigger": True,
            "ban_duration": 86400,
        },
        "dashboard": {
            "enabled": True,
            "port": 8081,
            "path": "/aegis-dashboard",
            "auth_enabled": False,
            "username": "admin",
            "password": "aegisguard",
            "refresh_interval": 5,
        },
        "logging": {
            "level": "INFO",
            "file": "aegisguard.log",
            "max_size_mb": 50,
            "backup_count": 5,
            "console": True,
            "access_log": "access.log",
        },
        "ip_reputation": {
            "enabled": True,
            "decay_rate": 0.95,
            "initial_score": 1.0,
            "min_score": 0.0,
            "ban_threshold": 0.1,
            "ban_duration": 3600,
            "max_entries": 10000,
        },
    }

    def __init__(self, config_path: Optional[str] = None):
        """Initialize configuration manager.

        Args:
            config_path: Path to configuration file (JSON or YAML-like).
        """
        self._config: Dict[str, Any] = {}
        self._load_defaults()
        if config_path:
            self._load_file(config_path)
        self._apply_env_overrides()

    def _load_defaults(self) -> None:
        """Load default configuration."""
        import copy
        self._config = copy.deepcopy(self.DEFAULT_CONFIG)

    def _load_file(self, path: str) -> None:
        """Load configuration from file (JSON format, YAML-like via simple parser)."""
        if not os.path.exists(path):
            return

        with open(path, "r", encoding="utf-8") as f:
            content = f.read().strip()

        if path.endswith(".json"):
            file_config = json.loads(content)
        else:
            # Simple YAML-like parser for basic key-value and nested structures
            file_config = self._parse_simple_yaml(content)

        self._deep_merge(self._config, file_config)

    def _parse_simple_yaml(self, content: str) -> Dict[str, Any]:
        """Parse simple YAML-like configuration format.

        Supports:
        - key: value (strings, numbers, booleans)
        - nested indentation
        - lists with - prefix
        - comments with #
        """
        result: Dict[str, Any] = {}
        stack = [result]
        current_indent = -1

        for line in content.split("\n"):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            indent = len(line) - len(line.lstrip())

            # Calculate indent level
            if indent > current_indent:
                current_indent = indent
            elif indent < current_indent:
                while len(stack) > 1 and indent < current_indent:
                    stack.pop()
                    current_indent -= 2  # Assuming 2-space indent

            if stripped.startswith("- "):
                # List item
                value = stripped[2:].strip()
                parsed_value = self._parse_value(value)
                if isinstance(stack[-1], dict):
                    # Find the last list in the parent
                    last_key = list(stack[-1].keys())[-1] if stack[-1] else None
                    if last_key and isinstance(stack[-1].get(last_key), list):
                        stack[-1][last_key].append(parsed_value)
            elif ":" in stripped:
                key, _, value = stripped.partition(":")
                key = key.strip()
                value = value.strip()

                if value:
                    parsed_value = self._parse_value(value)
                    stack[-1][key] = parsed_value
                else:
                    new_dict: Dict[str, Any] = {}
                    stack[-1][key] = new_dict
                    stack.append(new_dict)

        return result

    def _parse_value(self, value: str) -> Any:
        """Parse a string value into appropriate Python type."""
        # Boolean
        if value.lower() in ("true", "yes", "on"):
            return True
        if value.lower() in ("false", "no", "off"):
            return False

        # None
        if value.lower() in ("null", "none", "~"):
            return None

        # Number
        try:
            if "." in value:
                return float(value)
            return int(value)
        except ValueError:
            pass

        # Quoted string
        if (value.startswith('"') and value.endswith('"')) or \
           (value.startswith("'") and value.endswith("'")):
            return value[1:-1]

        # List (inline)
        if value.startswith("[") and value.endswith("]"):
            inner = value[1:-1].strip()
            if not inner:
                return []
            return [self._parse_value(item.strip()) for item in inner.split(",")]

        return value

    def _apply_env_overrides(self) -> None:
        """Apply environment variable overrides (AEGIS_ prefix)."""
        for key, value in os.environ.items():
            if key.startswith("AEGIS_"):
                config_key = key[6:].lower()  # Remove AEGIS_ prefix
                # Handle nested keys with __ separator
                parts = [p for p in config_key.split("__") if p]
                if parts:
                    self._set_nested(self._config, parts, self._parse_value(value))

    def _set_nested(self, d: Dict[str, Any], keys: List[str], value: Any) -> None:
        """Set a nested dictionary value using a list of keys."""
        for key in keys[:-1]:
            if key not in d:
                d[key] = {}
            d = d[key]
        d[keys[-1]] = value

    def _deep_merge(self, base: Dict[str, Any], override: Dict[str, Any]) -> None:
        """Deep merge override dict into base dict."""
        for key, value in override.items():
            if key in base and isinstance(base[key], dict) and isinstance(value, dict):
                self._deep_merge(base[key], value)
            else:
                base[key] = value

    def get(self, path: str, default: Any = None) -> Any:
        """Get configuration value by dot-separated path.

        Args:
            path: Dot-separated config path (e.g., 'server.port').
            default: Default value if path not found.

        Returns:
            Configuration value.
        """
        keys = path.split(".")
        current = self._config
        for key in keys:
            if isinstance(current, dict) and key in current:
                current = current[key]
            else:
                return default
        return current

    def set(self, path: str, value: Any) -> None:
        """Set configuration value by dot-separated path."""
        keys = path.split(".")
        self._set_nested(self._config, keys, value)

    @property
    def config(self) -> Dict[str, Any]:
        """Get full configuration dictionary."""
        return self._config

    def save(self, path: str) -> None:
        """Save current configuration to JSON file."""
        with open(path, "w", encoding="utf-8") as f:
            json.dump(self._config, f, indent=2, ensure_ascii=False)

    def validate(self) -> List[str]:
        """Validate configuration and return list of issues."""
        issues = []
        port = self.get("server.port")
        if port and (not isinstance(port, int) or port < 1 or port > 65535):
            issues.append(f"Invalid server.port: {port}")

        upstream = self.get("server.upstream")
        if upstream and not (upstream.startswith("http://") or upstream.startswith("https://")):
            issues.append(f"Invalid server.upstream: {upstream} (must start with http:// or https://)")

        return issues

    def __repr__(self) -> str:
        return f"ConfigManager(server={self.get('server.host')}:{self.get('server.port')})"
