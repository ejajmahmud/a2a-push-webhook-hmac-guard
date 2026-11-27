"""Core rotating HMAC keyring, signer, timestamp skew check, and nonce replay guard for A2A webhooks."""
import hashlib
import hmac
import secrets
import time
from dataclasses import dataclass
from typing import Dict, Optional


class WebhookSecurityError(ValueError):
    """Raised when A2A webhook signature, timestamp, nonce, or keyring verification fails."""


class RotatingHMACKeyring:
    """Manages active and grace-period HMAC-SHA256 keys by key ID (kid)."""

    def __init__(self, initial_keys: Dict[str, bytes], active_kid: Optional[str] = None):
        if not initial_keys:
            raise WebhookSecurityError("Keyring requires at least one key")
        self._keys: Dict[str, bytes] = dict(initial_keys)
        self.active_kid = active_kid or next(iter(self._keys))
        if self.active_kid not in self._keys:
            raise WebhookSecurityError(f"active_kid {self.active_kid!r} not found in initial_keys")

    def rotate(self, new_kid: str, new_secret: bytes) -> None:
        if not new_kid or not new_secret:
            raise WebhookSecurityError("new_kid and new_secret must be non-empty")
        if new_kid in self._keys:
            raise WebhookSecurityError(f"Key ID {new_kid!r} already exists")
        self._keys[new_kid] = new_secret
        self.active_kid = new_kid

    def revoke(self, kid: str) -> None:
        if kid == self.active_kid:
            raise WebhookSecurityError("Cannot revoke the currently active signing key")
        self._keys.pop(kid, None)

    def get_active(self) -> tuple:
        return self.active_kid, self._keys[self.active_kid]

    def get_key(self, kid: str) -> Optional[bytes]:
        return self._keys.get(kid)


@dataclass
class VerificationResult:
    valid: bool
    kid: str
    timestamp: int
    nonce: str
    payload_sha256: str


class WebhookGuard:
    """Signs and verifies A2A task push-notification webhooks with replay protection."""

    HEADER_NAME = "X-A2A-Signature"

    def __init__(self, keyring: RotatingHMACKeyring, max_skew_seconds: int = 300):
        self.keyring = keyring
        self.max_skew_seconds = max_skew_seconds
        self._seen_nonces: Dict[str, int] = {}

    def _canonical_message(self, timestamp: int, nonce: str, raw_body: bytes) -> bytes:
        return f"{timestamp}.{nonce}.".encode("ascii") + raw_body

    def sign_webhook(
        self,
        raw_body: bytes,
        timestamp: Optional[int] = None,
        nonce: Optional[str] = None,
    ) -> Dict[str, str]:
        ts = int(time.time()) if timestamp is None else int(timestamp)
        n = nonce or secrets.token_hex(12)
        kid, secret = self.keyring.get_active()
        msg = self._canonical_message(ts, n, raw_body)
        sig = hmac.new(secret, msg, hashlib.sha256).hexdigest()
        return {
            self.HEADER_NAME: f"t={ts},kid={kid},nonce={n},v1={sig}",
            "Content-Type": "application/json",
        }

    def _parse_header(self, header_value: str) -> Dict[str, str]:
        parts: Dict[str, str] = {}
        for segment in header_value.split(","):
            if "=" not in segment:
                continue
            k, v = segment.strip().split("=", 1)
            parts[k.strip()] = v.strip()
        for req in ("t", "kid", "nonce", "v1"):
            if not parts.get(req):
                raise WebhookSecurityError(f"Missing '{req}' field in {self.HEADER_NAME}")
        return parts

    def _prune_nonces(self, now_ts: int) -> None:
        cutoff = now_ts - self.max_skew_seconds
        expired = [n for n, ts in self._seen_nonces.items() if ts < cutoff]
        for n in expired:
            del self._seen_nonces[n]

    def verify_webhook(
        self,
        raw_body: bytes,
        headers: Dict[str, str],
        now: Optional[int] = None,
    ) -> VerificationResult:
        lowered = {k.lower(): v for k, v in headers.items()}
        sig_header = lowered.get(self.HEADER_NAME.lower())
        if not sig_header:
            raise WebhookSecurityError(f"Missing {self.HEADER_NAME} header")

        fields = self._parse_header(sig_header)
        try:
            ts = int(fields["t"])
        except ValueError as exc:
            raise WebhookSecurityError("Non-integer timestamp in signature header") from exc

        now_ts = int(time.time()) if now is None else int(now)
        if abs(now_ts - ts) > self.max_skew_seconds:
            raise WebhookSecurityError(f"Webhook timestamp outside +/-{self.max_skew_seconds}s window")

        kid = fields["kid"]
        secret = self.keyring.get_key(kid)
        if secret is None:
            raise WebhookSecurityError(f"Unknown or revoked key ID: {kid}")

        nonce = fields["nonce"]
        self._prune_nonces(now_ts)
        if nonce in self._seen_nonces:
            raise WebhookSecurityError(f"Webhook replay detected for nonce {nonce}")

        msg = self._canonical_message(ts, nonce, raw_body)
        expected = hmac.new(secret, msg, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, fields["v1"]):
            raise WebhookSecurityError("Webhook HMAC-SHA256 signature mismatch")

        self._seen_nonces[nonce] = ts
        return VerificationResult(
            valid=True,
            kid=kid,
            timestamp=ts,
            nonce=nonce,
            payload_sha256=hashlib.sha256(raw_body).hexdigest(),
        )
