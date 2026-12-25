"""Least-privileged Hermes -> CareerOS broker client (Part 1, 2, 3)."""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

BROKER_BASE = os.environ.get("CAREEROS_BROKER_URL", "http://broker-agent:8001").rstrip("/")


def _token() -> str:
    tok = os.environ.get("CAREEROS_BROKER_TOKEN", "").strip()
    if not tok:
        sys.stderr.write("CAREEROS_BROKER_TOKEN is not set.\n")
        sys.exit(2)
    return tok


def _call(method: str, path: str, body: bytes | None = None) -> int:
    headers = {"Authorization": "Bearer " + _token()}
    if body is not None:
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(BROKER_BASE + path, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            sys.stdout.write(resp.read().decode("utf-8", errors="replace") + "\n")
            return 0
    except urllib.error.HTTPError as e:
        sys.stdout.write(e.read().decode("utf-8", errors="replace") + "\n")
        return 1


def main() -> int:
    if len(sys.argv) < 2:
        sys.stderr.write("Usage: propose_client.py <snapshot|facts|memory-search|commitments|propose|status|propose-fact|propose-commitment|emails-search|email-summary|thread>\n")
        return 2
    cmd = sys.argv[1]
    if cmd == "snapshot":
        return _call("GET", "/v1/memory/snapshot")
    if cmd == "facts":
        return _call("GET", "/v1/facts")
    if cmd == "commitments":
        return _call("GET", "/v1/commitments")
    if cmd == "memory-search":
        q = sys.argv[2] if len(sys.argv) >= 3 else ""
        qs = urllib.parse.urlencode({"q": q})
        return _call("GET", f"/v1/memory/search?{qs}")
    if cmd == "propose":
        obj = json.loads(sys.stdin.read())
        return _call("POST", "/v1/actions/propose", json.dumps(obj).encode("utf-8"))
    if cmd == "propose-fact":
        obj = json.loads(sys.stdin.read())
        return _call("POST", "/v1/facts/propose", json.dumps(obj).encode("utf-8"))
    if cmd == "propose-commitment":
        obj = json.loads(sys.stdin.read())
        return _call("POST", "/v1/commitments/propose", json.dumps(obj).encode("utf-8"))
    if cmd == "status":
        if len(sys.argv) != 3 or not re.fullmatch(r"[0-9a-fA-F\-]{8,64}", sys.argv[2]):
            sys.stderr.write("Invalid action_id.\n")
            return 2
        return _call("GET", f"/v1/actions/{sys.argv[2]}/status")
    if cmd == "emails-search":
        q = sys.argv[2] if len(sys.argv) >= 3 else ""
        qs = urllib.parse.urlencode({"q": q}) if q else ""
        return _call("GET", f"/v1/emails/search{'?' + qs if qs else ''}")
    if cmd == "email-summary":
        if len(sys.argv) != 3 or not re.fullmatch(r"[A-Za-z0-9._\-]{1,128}", sys.argv[2]):
            sys.stderr.write("Invalid message_id.\n")
            return 2
        return _call("GET", f"/v1/emails/{sys.argv[2]}/summary")
    if cmd == "thread":
        if len(sys.argv) != 3 or not re.fullmatch(r"[A-Za-z0-9._\-]{1,128}", sys.argv[2]):
            sys.stderr.write("Invalid thread_id.\n")
            return 2
        return _call("GET", f"/v1/threads/{sys.argv[2]}")
    sys.stderr.write(f"Disallowed command: {cmd}\n")
    return 2


if __name__ == "__main__":
    sys.exit(main())
