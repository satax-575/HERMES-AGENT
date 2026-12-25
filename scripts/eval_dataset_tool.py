"""Offline encrypted Gmail evaluation dataset tool (Part 2.8 / DATA-RULES.md section 4).

- Stores IDs and labels ONLY (never email bodies, raw HTML, subjects, or attachments).
- Encrypts with AES-256-GCM using a key derived via scrypt (n=2**15, r=8, p=1).
- Enforces 30-day default TTL via eval-manifest.json (zero IDs or content in manifest).
- Supports zero-byte overwrite + unlink on delete (SSD wear-leveling caveat applies).
"""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"COS_EVAL_V1\n"
SALT_LEN = 16
NONCE_LEN = 12
SCRYPT_N = 2 ** 15
SCRYPT_R = 8
SCRYPT_P = 1
DEFAULT_TTL_DAYS = 30
ALLOWED_ITEM_KEYS = frozenset({"message_id", "important", "category", "notes"})
FORBIDDEN_KEYS = frozenset({"body", "raw_body", "html", "raw_html", "raw_mime", "subject", "snippet", "attachments"})


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _derive_key(passphrase: str, salt: bytes) -> bytes:
    if not passphrase or len(passphrase) < 8:
        raise ValueError("Passphrase must be at least 8 characters.")
    kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return kdf.derive(passphrase.encode("utf-8"))


def validate_eval_records(records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    if not isinstance(records, list) or not records:
        raise ValueError("Dataset must be a non-empty JSON list.")
    seen: set[str] = set()
    clean: list[dict[str, Any]] = []
    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            raise ValueError(f"Item {idx} must be an object.")
        keys = set(rec.keys())
        bad = keys & FORBIDDEN_KEYS
        if bad:
            raise ValueError(f"Forbidden email-content key(s) rejected in item {idx}: {sorted(bad)}")
        extra = keys - ALLOWED_ITEM_KEYS
        if extra:
            raise ValueError(f"Unexpected key(s) in item {idx}: {sorted(extra)}")
        mid = str(rec.get("message_id") or "").strip()
        if not mid or len(mid) > 128:
            raise ValueError(f"Invalid message_id in item {idx}.")
        if mid in seen:
            raise ValueError(f"Duplicate message_id '{mid}' in item {idx}.")
        seen.add(mid)
        if not isinstance(rec.get("important"), bool):
            raise ValueError(f"Field 'important' must be boolean in item {idx}.")
        cat = str(rec.get("category") or "other").strip().lower()
        notes = str(rec.get("notes") or "")[:200]
        clean.append({"message_id": mid, "important": rec["important"], "category": cat, "notes": notes})
    return clean


def encrypt_dataset(
    records: list[dict[str, Any]],
    passphrase: str,
    enc_path: str,
    manifest_path: str,
    *,
    ttl_days: int = DEFAULT_TTL_DAYS,
    now: datetime | None = None,
) -> dict[str, Any]:
    clean = validate_eval_records(records)
    if ttl_days < 1 or ttl_days > 90:
        raise ValueError("ttl_days must be between 1 and 90.")
    ts = now or _now_utc()
    expires = ts + timedelta(days=ttl_days)
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    key = _derive_key(passphrase, salt)
    plaintext = json.dumps(clean, sort_keys=True).encode("utf-8")
    ct = AESGCM(key).encrypt(nonce, plaintext, MAGIC)
    blob = MAGIC + salt + nonce + ct

    os.makedirs(os.path.dirname(os.path.abspath(enc_path)), exist_ok=True)
    with open(enc_path, "wb") as f:
        f.write(blob)

    manifest = {
        "schema": "careeros-eval-manifest-v1",
        "created_at": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "ttl_days": int(ttl_days),
        "item_count": len(clean),
        "important_count": sum(1 for r in clean if r["important"]),
        "ciphertext_sha256": hashlib.sha256(blob).hexdigest(),
    }
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    return manifest


def decrypt_dataset(
    passphrase: str,
    enc_path: str,
    manifest_path: str,
    *,
    now: datetime | None = None,
) -> list[dict[str, Any]]:
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    exp = datetime.fromisoformat(str(manifest["expires_at"]).replace("Z", "+00:00"))
    cur = now or _now_utc()
    if cur > exp:
        raise TimeoutError(f"Eval dataset expired at {manifest['expires_at']} (30-day TTL). Renew or delete it.")
    with open(enc_path, "rb") as f:
        blob = f.read()
    if not blob.startswith(MAGIC) or len(blob) <= len(MAGIC) + SALT_LEN + NONCE_LEN:
        raise ValueError("Invalid encrypted eval file header.")
    off = len(MAGIC)
    salt = blob[off : off + SALT_LEN]
    nonce = blob[off + SALT_LEN : off + SALT_LEN + NONCE_LEN]
    ct = blob[off + SALT_LEN + NONCE_LEN :]
    key = _derive_key(passphrase, salt)
    pt = AESGCM(key).decrypt(nonce, ct, MAGIC)
    records = json.loads(pt.decode("utf-8"))
    return validate_eval_records(records)


def secure_delete_dataset(enc_path: str, manifest_path: str) -> dict[str, Any]:
    deleted: list[str] = []
    pre_sha = ""
    if os.path.isfile(enc_path):
        size = os.path.getsize(enc_path)
        with open(enc_path, "rb") as f:
            pre_sha = hashlib.sha256(f.read()).hexdigest()
        with open(enc_path, "r+b") as f:
            f.write(b"\x00" * size)
            f.flush()
            os.fsync(f.fileno())
        os.unlink(enc_path)
        deleted.append(os.path.basename(enc_path))
    if os.path.isfile(manifest_path):
        os.unlink(manifest_path)
        deleted.append(os.path.basename(manifest_path))
    return {
        "deleted": deleted,
        "pre_deletion_sha256": pre_sha,
        "deleted_at": _now_utc().strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


def _default_paths() -> tuple[str, str]:
    base = os.path.join(os.environ.get("LOCALAPPDATA", "."), "CareerOS", "eval")
    return os.path.join(base, "gmail-eval-v1.enc"), os.path.join(base, "eval-manifest.json")


def main() -> int:
    def_enc, def_man = _default_paths()
    parser = argparse.ArgumentParser(description="CareerOS offline encrypted Gmail eval dataset tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    pe = sub.add_parser("encrypt")
    pe.add_argument("--input", required=True, help="JSON list of {message_id, important, category, notes}")
    pe.add_argument("--out", default=def_enc)
    pe.add_argument("--manifest", default=def_man)
    pe.add_argument("--ttl-days", type=int, default=DEFAULT_TTL_DAYS)

    pi = sub.add_parser("inspect")
    pi.add_argument("--manifest", default=def_man)

    pd = sub.add_parser("delete")
    pd.add_argument("--out", default=def_enc)
    pd.add_argument("--manifest", default=def_man)

    args = parser.parse_args()
    if args.cmd == "encrypt":
        with open(args.input, "r", encoding="utf-8") as f:
            data = json.load(f)
        pw = getpass.getpass("Eval dataset passphrase (min 8 chars): ")
        man = encrypt_dataset(data, pw, args.out, args.manifest, ttl_days=args.ttl_days)
        print(json.dumps(man, indent=2))
        return 0
    if args.cmd == "inspect":
        with open(args.manifest, "r", encoding="utf-8") as f:
            print(f.read())
        return 0
    if args.cmd == "delete":
        print(json.dumps(secure_delete_dataset(args.out, args.manifest), indent=2))
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
