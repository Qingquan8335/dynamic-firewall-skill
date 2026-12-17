import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1]

class ProsecutorCLITests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "dynamic_firewall"
        shutil.copytree(SOURCE, self.root, ignore=shutil.ignore_patterns("audit", "__pycache__", "*.pyc"))
        self.script = self.root / "scripts" / "prosecutor.py"
        self.rules = self.root / "references" / "verdict-rules.json"

    def tearDown(self): self.tmp.cleanup()

    def run_cli(self, *args, ok=True):
        p = subprocess.run([sys.executable, str(self.script), *args], text=True, capture_output=True, timeout=15)
        if ok: self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        return p

    def json_out(self, *args): return json.loads(self.run_cli(*args).stdout)

    def verdict(self, verdict, ident="evil.example", case="c-1"):
        return self.json_out("record-verdict", "--case-key", case, "--identifier", ident,
            "--defendant", ident, "--verdict", verdict)

    def test_guilty_blacklists(self):
        self.verdict("guilty")
        self.assertEqual(self.json_out("check", "evil.example")["result"], "blacklist")

    def test_pardon_whitelists(self):
        self.verdict("pardon")
        self.assertEqual(self.json_out("check", "evil.example")["result"], "whitelist")

    def test_innocent_does_not_whitelist(self):
        self.verdict("innocent")
        self.assertEqual(self.json_out("check", "evil.example")["result"], "unlisted")
        self.assertEqual(len(json.loads(self.rules.read_text())["verdict_history"]), 1)

    def test_delete_does_not_blacklist(self):
        self.verdict("guilty")
        self.verdict("delete")
        self.assertEqual(self.json_out("check", "evil.example")["result"], "unlisted")

    def test_blacklist_exact_match_no_substring(self):
        self.verdict("guilty", "evil.example")
        self.assertEqual(self.json_out("check", "not-evil.example")["result"], "unlisted")

    def test_domain_case_and_trailing_dot_normalization(self):
        self.verdict("guilty", "EVIL.EXAMPLE.")
        self.assertEqual(self.json_out("check", "evil.example")["result"], "blacklist")

    def test_blacklist_precedes_whitelist_on_conflict(self):
        self.verdict("guilty", "same.example", "g")
        self.verdict("pardon", "same.example", "p")
        # A valid verdict removes the opposite list, so inject a corrupt conflict fixture.
        d=json.loads(self.rules.read_text()); d["blacklist"].append(d["whitelist"][0]); self.rules.write_text(json.dumps(d))
        self.assertEqual(self.json_out("check", "same.example")["result"], "blacklist")

    def test_file_local_is_idempotent(self):
        args=("file-local", "--case-key", "k1", "--defendant", "x", "--charge", "c", "--evidence", "e", "--level", "yellow", "--recommendation", "r", "--disposition", "d")
        self.assertTrue(self.json_out(*args)["filed"])
        self.assertTrue(self.json_out(*args)["deduped"])
        self.assertEqual(len((self.root/"audit/cases.jsonl").read_text().splitlines()), 1)

    def test_case_local_status_is_pending_sync(self):
        out=self.json_out("file-local", "--case-key", "k", "--defendant", "x", "--charge", "c", "--evidence", "e", "--level", "red", "--recommendation", "r", "--disposition", "d")
        self.assertEqual(out["local_status"], "pending_sync"); self.assertEqual(out["court_sync"], "not_performed")

    def test_corrupt_case_ledger_refuses_append(self):
        audit=self.root/"audit"; audit.mkdir(); (audit/"cases.jsonl").write_text("{bad}\n")
        p=self.run_cli("file-local", "--case-key", "k", "--defendant", "x", "--charge", "c", "--evidence", "e", "--level", "red", "--recommendation", "r", "--disposition", "d", ok=False)
        self.assertEqual(p.returncode, 2)

    def test_remove_case_only_removes_policy(self):
        self.verdict("guilty", case="g1")
        self.json_out("remove-case", "--case-key", "g1")
        self.assertEqual(self.json_out("check", "evil.example")["result"], "unlisted")
        self.assertEqual(len(json.loads(self.rules.read_text())["verdict_history"]), 1)

    def test_remove_reports_no_court_sync(self):
        out=self.json_out("remove-case", "--case-key", "none")
        self.assertEqual(out["court_sync"], "not_performed")

    def test_baseline_update_requires_confirmation(self):
        p=self.run_cli("scan", "--update-baseline", ok=False)
        self.assertEqual(p.returncode, 2)

    def test_baseline_update_with_confirmation(self):
        out=self.json_out("scan", "--update-baseline", "--confirm-baseline-update")
        self.assertEqual(out["baseline"], "written")

    def test_scan_reports_manual_scheduler(self):
        self.assertEqual(self.json_out("scan")["scheduler"], "not_implemented_run_manually")

    def test_scan_excludes_pycache(self):
        skill=self.root.parent/"noise_skill"; (skill/"__pycache__").mkdir(parents=True); (skill/"__pycache__/x.pyc").write_bytes(b"a")
        before=__import__("hashlib").sha256()
        # Ensure helper runs despite cache-only skill; cache files count as zero.
        import importlib.util
        spec=importlib.util.spec_from_file_location("prosecutor", self.script); mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
        self.assertEqual(mod.skill_hashes()["noise_skill"]["files"], 0)

    def test_verdict_output_never_claims_sync(self):
        out=self.verdict("guilty")
        self.assertEqual(out["policy_sync"], "local_only"); self.assertEqual(out["court_sync"], "not_performed")

    def test_empty_identifier_rejected(self):
        p=self.run_cli("record-verdict", "--case-key", "k", "--identifier", " ", "--defendant", "x", "--verdict", "guilty", ok=False)
        self.assertEqual(p.returncode, 2)

    def test_unknown_identifier_is_unlisted(self):
        self.assertEqual(self.json_out("check", "unknown.example")["result"], "unlisted")

    def test_sha256_exact_match(self):
        digest="a"*64
        self.run_cli("record-verdict", "--case-key", "sha", "--identifier", digest, "--identifier-type", "sha256", "--defendant", "file", "--verdict", "guilty")
        self.assertEqual(self.json_out("check", digest)["result"], "blacklist")

    def test_expired_entry_is_ignored(self):
        d=json.loads(self.rules.read_text()); d["blacklist"].append({"identifier":"expired.example", "identifier_type":"domain", "status":"active", "expires_at":"2000-01-01T00:00:00+00:00"}); self.rules.write_text(json.dumps(d))
        self.assertEqual(self.json_out("check", "expired.example")["result"], "unlisted")

    def test_duplicate_case_key_is_not_appended_twice(self):
        args=("file-local", "--case-key", "same", "--defendant", "x", "--charge", "c", "--evidence", "e", "--level", "yellow", "--recommendation", "r", "--disposition", "d")
        self.json_out(*args); self.json_out(*args)
        self.assertEqual(len((self.root/"audit/cases.jsonl").read_text().splitlines()), 1)

    def test_baseline_scan_does_not_claim_to_create_cases(self):
        out=self.json_out("scan")
        self.assertIn("findings", out)
        self.assertEqual(out["scheduler"], "not_implemented_run_manually")

if __name__ == "__main__": unittest.main(verbosity=2)
