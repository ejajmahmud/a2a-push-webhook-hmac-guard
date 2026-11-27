"""CLI for A2A Push Webhook HMAC Guard."""
import argparse
import json
from dataclasses import asdict
from .core import RotatingHMACKeyring, WebhookGuard


def main():
    parser = argparse.ArgumentParser(description="A2A Push Webhook HMAC Guard CLI")
    parser.add_argument("--task-id", default="task-901")
    parser.add_argument("--state", default="completed")
    args = parser.parse_args()

    keyring = RotatingHMACKeyring({"k1": b"demo-a2a-secret"})
    guard = WebhookGuard(keyring)
    body = json.dumps({"taskId": args.task_id, "state": args.state}).encode("utf-8")
    hdrs = guard.sign_webhook(body)
    res = guard.verify_webhook(body, hdrs)
    print(json.dumps({"headers": hdrs, "verification": asdict(res)}, indent=2))


if __name__ == "__main__":
    main()
