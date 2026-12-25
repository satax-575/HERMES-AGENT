"""Fail-closed entrypoint for optional Part 5 / 5E adapter containers.

When the service's *_ENABLED env flag is not 'true', logs disabled status and
idles without opening any listening socket or making any outbound request.
When ADAPTER_PLATFORM=instagram, ADAPTER_ENABLED=true, and the broker pull URL
and token are configured, polls the broker's narrow ig_adapter listener (:8004)
with zero listening ports, verifies approval records before publishing, and
reports exact outcomes back to the broker.
"""

from __future__ import annotations

import json
import os
import sys
import time
from typing import Any


def resolve_adapter_mode(env: dict[str, str] | None = None) -> dict[str, Any]:
    e = os.environ if env is None else env
    platform = (e.get("ADAPTER_PLATFORM") or "").strip().lower()
    if platform in ("linkedin", "instagram"):
        enabled = (e.get("ADAPTER_ENABLED") or "false").strip().lower() == "true"
        return {
            "role": f"{platform}-executor",
            "enabled": enabled,
            "proxy_configured": bool((e.get("HTTPS_PROXY") or "").strip()),
            "broker_configured": bool(
                (e.get("BROKER_IG_URL") or "").strip()
                and (e.get("ADAPTER_BROKER_TOKEN_FILE") or "").strip()
            ),
        }
    if "JOBS_FETCHER_ENABLED" in e:
        return {
            "role": "jobs-fetcher",
            "enabled": (e.get("JOBS_FETCHER_ENABLED") or "false").strip().lower() == "true",
            "proxy_configured": bool((e.get("HTTPS_PROXY") or "").strip()),
            "broker_configured": False,
        }
    if "LINKEDIN_READER_ENABLED" in e:
        return {
            "role": "linkedin-reader",
            "enabled": (e.get("LINKEDIN_READER_ENABLED") or "false").strip().lower() == "true",
            "proxy_configured": bool((e.get("HTTPS_PROXY") or "").strip()),
            "broker_configured": False,
        }
    return {"role": "unknown", "enabled": False, "proxy_configured": False, "broker_configured": False}


def _read_secret(path: str) -> str:
    with open(path, "r", encoding="utf-8") as f:
        val = f.read().strip()
    if len(val) < 16:
        raise RuntimeError(f"Secret file '{path}' empty or too short.")
    return val


def main() -> int:
    mode = resolve_adapter_mode()
    if not mode["enabled"]:
        print(
            json.dumps({"status": "disabled_fail_closed", **mode}, sort_keys=True),
            flush=True,
        )
        while True:
            time.sleep(3600)

    if mode["role"] == "instagram-executor" and mode["broker_configured"]:
        import instagram_executor as ig

        broker_url = os.environ["BROKER_IG_URL"].strip()
        broker_tok_file = os.environ["ADAPTER_BROKER_TOKEN_FILE"].strip()
        hmac_key_file = os.environ.get("ADAPTER_HMAC_KEY_FILE", "/run/secrets/hmac_key").strip()
        token_file = os.environ.get("ADAPTER_TOKEN_FILE", "/run/secrets/instagram_oauth_token.json").strip()
        poll_sec = max(5, int(os.environ.get("ADAPTER_POLL_INTERVAL_SEC", "15")))

        if not (os.path.isfile(broker_tok_file) and os.path.isfile(hmac_key_file)):
            print(
                json.dumps({"status": "enabled_standby_missing_secret", **mode}, sort_keys=True),
                flush=True,
            )
            while True:
                time.sleep(3600)

        broker_tok = _read_secret(broker_tok_file)
        hmac_key = _read_secret(hmac_key_file)
        client = ig.InstagramAdapterClient(broker_url, broker_tok)
        print(
            json.dumps({"status": "polling_broker", "poll_interval_sec": poll_sec, **mode}, sort_keys=True),
            flush=True,
        )
        while True:
            try:
                cyc = ig.run_poll_cycle(
                    client,
                    hmac_key=hmac_key,
                    env_enabled=True,
                    token_file=token_file,
                )
                if cyc.get("processed"):
                    print(
                        json.dumps({"status": cyc["status"], "execution_id": cyc.get("execution_id"), "action_id": cyc.get("action_id")}, sort_keys=True),
                        flush=True,
                    )
            except Exception as exc:
                print(json.dumps({"status": "poll_error", "error": type(exc).__name__}, sort_keys=True), flush=True)
            time.sleep(poll_sec)

    print(
        json.dumps(
            {
                "status": "enabled_standby",
                "note": "Broker pull URL/token not mounted; manual docker exec mode only.",
                **mode,
            },
            sort_keys=True,
        ),
        flush=True,
    )
    while True:
        time.sleep(3600)


if __name__ == "__main__":
    sys.exit(main())
