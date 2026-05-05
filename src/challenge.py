"""
JavaScript Challenge Generator
JavaScript 挑战生成器 - 动态 JS 验证
"""

import hashlib
import hmac
import math
import os
import random
import time
import base64
from typing import Optional


class JSChallenge:
    """Generates JavaScript challenges to verify browser clients.

    The challenge requires the client to execute JavaScript code that
    computes a value and sets it as a cookie. Non-browser clients
    (most AI crawlers) will fail this challenge.
    """

    def __init__(
        self,
        cookie_name: str = "aegis_verified",
        cookie_expiry: int = 86400,
        secret_key: Optional[str] = None,
        difficulty: str = "medium",
    ):
        """Initialize JS challenge generator.

        Args:
            cookie_name: Name of the verification cookie.
            cookie_expiry: Cookie expiry time in seconds.
            secret_key: Secret key for signing challenges (auto-generated if None).
            difficulty: Challenge difficulty (easy/medium/hard).
        """
        self._cookie_name = cookie_name
        self._cookie_expiry = cookie_expiry
        self._secret = secret_key or os.urandom(32).hex()
        self._difficulty = difficulty
        self._pending_challenges: dict = {}

        self._difficulty_config = {
            "easy": {"operations": 2, "max_number": 100},
            "medium": {"operations": 4, "max_number": 1000},
            "hard": {"operations": 6, "max_number": 10000},
        }

    def generate_challenge(self, client_ip: str) -> dict:
        """Generate a new JavaScript challenge for a client.

        Args:
            client_ip: Client IP address.

        Returns:
            Dictionary with challenge details.
        """
        config = self._difficulty_config.get(self._difficulty, self._difficulty_config["medium"])

        # Generate random math challenge
        operations = []
        result = random.randint(1, config["max_number"])

        for _ in range(config["operations"]):
            op = random.choice(["+", "-", "*"])
            operand = random.randint(1, config["max_number"])

            if op == "+":
                result += operand
            elif op == "-":
                result -= operand
            elif op == "*":
                result *= operand

            operations.append((op, operand))

        # Create challenge token
        challenge_id = hashlib.sha256(
            f"{client_ip}:{time.time()}:{random.random()}".encode()
        ).hexdigest()[:16]

        # Sign the expected result
        signature = hmac.new(
            self._secret.encode(),
            f"{challenge_id}:{result}".encode(),
            hashlib.sha256
        ).hexdigest()[:16]

        # Store pending challenge
        self._pending_challenges[challenge_id] = {
            "expected": result,
            "signature": signature,
            "created": time.time(),
            "ip": client_ip,
        }

        # Generate JavaScript code
        js_code = self._generate_js_code(challenge_id, operations)

        # Generate HTML challenge page
        html = self._generate_challenge_html(js_code, challenge_id)

        return {
            "challenge_id": challenge_id,
            "html": html,
            "js_code": js_code,
        }

    def _generate_js_code(self, challenge_id: str, operations: list) -> str:
        """Generate JavaScript code for the challenge.

        Args:
            challenge_id: Unique challenge identifier.
            operations: List of (operator, operand) tuples.

        Returns:
            JavaScript code string.
        """
        # Add some obfuscation
        var_names = ["_a", "_b", "_c", "_d", "_e", "_f"]
        random.shuffle(var_names)

        # Start with a random initial value
        initial_value = random.randint(1, 100)

        js = f"""
(function() {{
    var {var_names[0]} = document;
    var {var_names[1]} = {var_names[0]}.cookie;
    var {var_names[2]} = {initial_value};
    """

        for op, operand in operations:
            js += f"    {var_names[2]} {op}= {operand};\n"

        js += f"""
    var {var_names[3]} = "{challenge_id}=" + {var_names[2]};
    {var_names[0]}.cookie = {var_names[3]} + ";path=/;max-age={self._cookie_expiry};SameSite=Lax";
    {var_names[0]}.location.reload();
}})();
"""
        return js

    def _generate_challenge_html(self, js_code: str, challenge_id: str) -> str:
        """Generate HTML page with JavaScript challenge.

        Args:
            js_code: JavaScript challenge code.
            challenge_id: Challenge identifier.

        Returns:
            HTML string.
        """
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <meta name="robots" content="noindex, nofollow">
    <title>Security Verification</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #0f0c29, #302b63, #24243e);
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            color: #fff;
        }}
        .container {{
            text-align: center;
            padding: 40px;
            max-width: 500px;
        }}
        .shield {{
            font-size: 64px;
            margin-bottom: 20px;
            animation: pulse 2s infinite;
        }}
        @keyframes pulse {{
            0%, 100% {{ transform: scale(1); opacity: 1; }}
            50% {{ transform: scale(1.1); opacity: 0.8; }}
        }}
        h1 {{ font-size: 24px; margin-bottom: 12px; }}
        p {{ color: #a0a0c0; font-size: 14px; line-height: 1.6; }}
        .spinner {{
            width: 40px; height: 40px;
            border: 3px solid rgba(255,255,255,0.1);
            border-top: 3px solid #6c63ff;
            border-radius: 50%;
            margin: 20px auto;
            animation: spin 1s linear infinite;
        }}
        @keyframes spin {{ to {{ transform: rotate(360deg); }} }}
        .powered {{
            margin-top: 30px;
            font-size: 12px;
            color: #606080;
        }}
    </style>
</head>
<body>
    <div class="container">
        <div class="shield">&#x1F6E1;</div>
        <h1>Security Verification</h1>
        <p>Verifying your browser... This will only take a moment.</p>
        <div class="spinner"></div>
        <p class="powered">Protected by AegisGuard</p>
    </div>
    <noscript>
        <meta http-equiv="refresh" content="0;url=/javascript-disabled">
    </noscript>
    <script>{js_code}</script>
</body>
</html>"""

    def verify(self, challenge_id: str, answer: int) -> bool:
        """Verify a challenge answer.

        Args:
            challenge_id: Challenge identifier.
            answer: Client's answer to the challenge.

        Returns:
            True if answer is correct and challenge is valid.
        """
        if challenge_id not in self._pending_challenges:
            return False

        challenge = self._pending_challenges[challenge_id]

        # Check expiry (5 minutes)
        if time.time() - challenge["created"] > 300:
            del self._pending_challenges[challenge_id]
            return False

        # Verify answer
        is_valid = challenge["expected"] == answer
        if is_valid:
            del self._pending_challenges[challenge_id]

        return is_valid

    def check_cookie(self, cookie_value: str, client_ip: str) -> bool:
        """Check if a verification cookie is valid.

        Args:
            cookie_value: Value of the verification cookie.
            client_ip: Client IP address.

        Returns:
            True if cookie is valid.
        """
        if not cookie_value:
            return False

        try:
            parts = cookie_value.split(":")
            if len(parts) != 2:
                return False

            challenge_id, answer_str = parts
            answer = int(answer_str)

            # Check against pending challenges
            if challenge_id in self._pending_challenges:
                challenge = self._pending_challenges[challenge_id]
                if challenge["ip"] != client_ip:
                    return False
                if challenge["expected"] == answer:
                    return True

            return False
        except (ValueError, IndexError):
            return False

    def generate_cookie_value(self, challenge_id: str, answer: int) -> str:
        """Generate a signed cookie value.

        Args:
            challenge_id: Challenge identifier.
            answer: Challenge answer.

        Returns:
            Signed cookie value string.
        """
        signature = hmac.new(
            self._secret.encode(),
            f"{challenge_id}:{answer}".encode(),
            hashlib.sha256
        ).hexdigest()[:16]
        return f"{challenge_id}:{answer}:{signature}"

    def cleanup_expired(self) -> int:
        """Remove expired challenges.

        Returns:
            Number of expired challenges removed.
        """
        now = time.time()
        expired = [
            cid for cid, challenge in self._pending_challenges.items()
            if now - challenge["created"] > 300
        ]
        for cid in expired:
            del self._pending_challenges[cid]
        return len(expired)

    @property
    def pending_count(self) -> int:
        """Get number of pending challenges."""
        return len(self._pending_challenges)
