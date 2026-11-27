"""Tests for A2A Push Webhook HMAC Guard."""
import unittest
from a2a_push_webhook_hmac_guard.core import RotatingHMACKeyring, WebhookGuard, WebhookSecurityError


class TestA2AWebhookGuard(unittest.TestCase):
    def test_sign_and_verify_roundtrip(self):
        kr = RotatingHMACKeyring({"k1": b"secret-1"})
        guard = WebhookGuard(kr, max_skew_seconds=120)
        body = b'{"taskId":"t1","status":"working"}'
        hdrs = guard.sign_webhook(body, timestamp=1000, nonce="nonce-1")
        res = guard.verify_webhook(body, hdrs, now=1020)
        self.assertTrue(res.valid)
        self.assertEqual(res.kid, "k1")

    def test_key_rotation_grace_and_revocation(self):
        kr = RotatingHMACKeyring({"k1": b"secret-1"})
        guard = WebhookGuard(kr, max_skew_seconds=300)
        body = b'{"taskId":"t2","status":"done"}'
        old_hdrs = guard.sign_webhook(body, timestamp=1000, nonce="n-old")
        kr.rotate("k2", b"secret-2")
        new_hdrs = guard.sign_webhook(body, timestamp=1005, nonce="n-new")
        # Both verify during grace period
        self.assertEqual(guard.verify_webhook(body, old_hdrs, now=1010).kid, "k1")
        self.assertEqual(guard.verify_webhook(body, new_hdrs, now=1010).kid, "k2")
        # Revoke k1 blocks subsequent k1 webhooks
        kr.revoke("k1")
        old_hdrs_2 = {
            "X-A2A-Signature": old_hdrs["X-A2A-Signature"].replace("n-old", "n-old-2")
        }
        with self.assertRaises(WebhookSecurityError):
            guard.verify_webhook(body, old_hdrs_2, now=1015)

    def test_replay_and_skew_window_rejection(self):
        kr = RotatingHMACKeyring({"k1": b"secret-1"})
        guard = WebhookGuard(kr, max_skew_seconds=60)
        body = b'{"taskId":"t3"}'
        hdrs = guard.sign_webhook(body, timestamp=1000, nonce="dup-1")
        guard.verify_webhook(body, hdrs, now=1010)
        with self.assertRaises(WebhookSecurityError):
            guard.verify_webhook(body, hdrs, now=1015)
        stale_hdrs = guard.sign_webhook(body, timestamp=1000, nonce="stale-1")
        with self.assertRaises(WebhookSecurityError):
            guard.verify_webhook(body, stale_hdrs, now=1100)

    def test_tampered_body_rejected(self):
        kr = RotatingHMACKeyring({"k1": b"secret-1"})
        guard = WebhookGuard(kr)
        hdrs = guard.sign_webhook(b'{"amount":10}', timestamp=1000, nonce="n-tamper")
        with self.assertRaises(WebhookSecurityError):
            guard.verify_webhook(b'{"amount":9999}', hdrs, now=1005)
