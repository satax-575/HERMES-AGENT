"""Unit tests for completion-hardening items (2.8 eval crypto tool, 5.3/5.5/8.3 adapter entrypoint, 10.7 hashed requests)."""

from __future__ import annotations

import os
import re
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SCRIPTS_DIR = os.path.join(REPO_ROOT, "scripts")
ADAPTERS_DIR = os.path.join(REPO_ROOT, "services", "part5-adapters")
for p in (SCRIPTS_DIR, ADAPTERS_DIR):
    if p not in sys.path:
        sys.path.insert(0, p)

import entrypoint as adapter_entry  # noqa: E402
import eval_dataset_tool as edt  # noqa: E402


class TestEvalDatasetTool(unittest.TestCase):
    def test_encrypt_decrypt_ttl_and_secure_delete(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            enc = os.path.join(td, "gmail-eval-v1.enc")
            man = os.path.join(td, "eval-manifest.json")
            now = datetime(2026, 12, 23, 12, 0, tzinfo=timezone.utc)
            recs = [
                {"message_id": "m1", "important": True, "category": "interview", "notes": "ok"},
                {"message_id": "m2", "important": False, "category": "newsletter", "notes": ""},
            ]
            meta = edt.encrypt_dataset(recs, "synthetic-passphrase", enc, man, ttl_days=30, now=now)
            self.assertEqual(meta["item_count"], 2)
            self.assertEqual(meta["important_count"], 1)

            # Confirm ciphertext does not leak message_id in plaintext
            with open(enc, "rb") as f:
                blob = f.read()
            self.assertNotIn(b"interview", blob)

            out = edt.decrypt_dataset("synthetic-passphrase", enc, man, now=now + timedelta(days=5))
            self.assertEqual(len(out), 2)
            self.assertEqual(out[0]["message_id"], "m1")

            with self.assertRaises(Exception):
                edt.decrypt_dataset("wrong-passphrase", enc, man, now=now)

            with self.assertRaises(TimeoutError):
                edt.decrypt_dataset("synthetic-passphrase", enc, man, now=now + timedelta(days=31))

            res = edt.secure_delete_dataset(enc, man)
            self.assertEqual(sorted(res["deleted"]), ["eval-manifest.json", "gmail-eval-v1.enc"])
            self.assertFalse(os.path.exists(enc))
            self.assertFalse(os.path.exists(man))

    def test_rejects_body_or_subject_keys_and_duplicates(self) -> None:
        for bad_key in ("body", "raw_body", "html", "raw_html", "raw_mime", "subject", "snippet", "attachments"):
            with self.assertRaises(ValueError):
                edt.validate_eval_records([{"message_id": "m1", "important": True, bad_key: "x"}])
        with self.assertRaises(ValueError):
            edt.validate_eval_records([
                {"message_id": "m1", "important": True},
                {"message_id": "m1", "important": False},
            ])


class TestAdapterDockerfileAndEntrypoint(unittest.TestCase):
    def test_dockerfile_exists_and_uses_pinned_non_root_python(self) -> None:
        df = os.path.join(ADAPTERS_DIR, "Dockerfile")
        self.assertTrue(os.path.isfile(df))
        with open(df, "r", encoding="utf-8") as f:
            txt = f.read()
        self.assertIn("FROM python@sha256:", txt)
        self.assertIn("USER 10006:10006", txt)
        self.assertIn("entrypoint.py", txt)
        self.assertNotIn(":latest", txt)

    def test_entrypoint_fails_closed_by_default(self) -> None:
        self.assertFalse(adapter_entry.resolve_adapter_mode({"ADAPTER_PLATFORM": "instagram"})["enabled"])
        self.assertFalse(adapter_entry.resolve_adapter_mode({"ADAPTER_PLATFORM": "linkedin"})["enabled"])
        self.assertFalse(adapter_entry.resolve_adapter_mode({"JOBS_FETCHER_ENABLED": "false"})["enabled"])
        self.assertFalse(adapter_entry.resolve_adapter_mode({"LINKEDIN_READER_ENABLED": "false"})["enabled"])
        self.assertTrue(adapter_entry.resolve_adapter_mode({"ADAPTER_PLATFORM": "instagram", "ADAPTER_ENABLED": "true"})["enabled"])


class TestHashedRequirements(unittest.TestCase):
    def test_gmail_requirements_requests_ge_2_33_and_hashed(self) -> None:
        for svc in ("gmail-connector", "gmail-executor"):
            req = os.path.join(REPO_ROOT, "services", svc, "requirements.txt")
            with open(req, "r", encoding="utf-8") as f:
                txt = f.read()
            m = re.search(r"requests==(\d+)\.(\d+)\.(\d+)", txt)
            self.assertIsNotNone(m, f"missing requests pin in {svc}")
            ver = tuple(int(x) for x in m.groups())
            self.assertGreaterEqual(ver, (2, 33, 0), f"requests too old in {svc}: {ver}")
            # Every package line must have a sha256 hash line following it
            lines = [ln.strip() for ln in txt.splitlines() if ln.strip()]
            pkg_lines = [ln for ln in lines if "==" in ln]
            hash_lines = [ln for ln in lines if ln.startswith("--hash=sha256:")]
            self.assertEqual(len(pkg_lines), len(hash_lines), f"hash count mismatch in {svc}")


if __name__ == "__main__":
    unittest.main()
