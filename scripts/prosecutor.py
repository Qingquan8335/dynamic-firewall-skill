#!/usr/bin/env python3
"""Dynamic Firewall prosecutor helper (stdlib only).

This helper records local decisions and checks policy lists. It does not enforce
OS/network isolation and does not synchronize with the Muse Safety Court.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "references" / "verdict-rules.json"
BASELINE = ROOT / "references" / "skill-baseline.json"
CASES = ROOT / "audit" / "cases.jsonl"
AUDIT_DIR = ROOT / "audit"
CUSTOM_SKILLS = ROOT.parent
EXCLUDED_DIRS = {"__pycache__", ".git", ".pytest_cache", ".mypy_cache", ".ruff_cache", "node_modules", "audit", ".venv", "venv"}
EXCLUDED_FILES = {"skill-baseline.json", "verdict-rules.json"}


def now():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


def emit(obj):
    print(json.dumps(obj, ensure_ascii=False, sort_keys=True))


class Lock:
    """Portable best-effort inter-process lock using atomic directory creation."""
    def __init__(self, target: Path, timeout=8.0):
        self.path = target.with_name(target.name + ".lock")
        self.timeout = timeout

    def __enter__(self):
        deadline = time.monotonic() + self.timeout
        while True:
            try:
                self.path.mkdir()
                (self.path / "owner").write_text(f"pid={os.getpid()}\ncreated={now()}\n", encoding="utf-8")
                return self
            except FileExistsError:
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"lock timeout: {self.path}")
                time.sleep(0.05)

    def __exit__(self, *_):
        try:
            for p in self.path.iterdir():
                p.unlink()
            self.path.rmdir()
        except FileNotFoundError:
            pass


def atomic_json(path: Path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, ensure_ascii=False, indent=2, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try: os.unlink(tmp_name)
        except FileNotFoundError: pass
        raise


def load_json(path: Path, default):
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as exc:
        raise ValueError(f"cannot read valid JSON from {path}: {exc}") from exc


def load_rules():
    rules = load_json(RULES, {"version": 2, "updated_at": now(), "blacklist": [], "whitelist": [], "verdict_history": []})
    for key in ("blacklist", "whitelist", "verdict_history"):
        rules.setdefault(key, [])
    rules["version"] = max(2, int(rules.get("version", 1)))
    return rules


def normalize_identifier(value: str, kind: str = "auto"):
    """Conservative normalization; never performs substring/wildcard matching."""
    value = (value or "").strip()
    if not value:
        return ""
    if kind == "sha256" or re.fullmatch(r"(?i)[0-9a-f]{64}", value):
        return value.lower()
    if kind == "url" or re.match(r"(?i)^https?://", value):
        parts = urlsplit(value)
        scheme = parts.scheme.lower()
        host = (parts.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
        if not host:
            return value
        try: port = parts.port
        except ValueError: return value
        netloc = host
        if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
            netloc += f":{port}"
        path = parts.path or "/"
        return urlunsplit((scheme, netloc, path, parts.query, ""))
    if kind == "domain":
        return value.rstrip(".").encode("idna").decode("ascii").lower()
    if kind == "auto" and re.fullmatch(r"(?i)(?:[a-z0-9-]+\.)+[a-z]{2,63}\.?", value):
        return value.rstrip(".").encode("idna").decode("ascii").lower()
    return value.casefold()


def entry_matches(identifier, entry):
    ident = normalize_identifier(identifier, entry.get("identifier_type", "auto"))
    stored = normalize_identifier(entry.get("identifier", ""), entry.get("identifier_type", "auto"))
    if not ident or not stored or ident != stored:
        return False
    if entry.get("expires_at"):
        try:
            expiry = datetime.fromisoformat(entry["expires_at"].replace("Z", "+00:00"))
            if expiry.tzinfo is None: expiry = expiry.replace(tzinfo=timezone.utc)
            if expiry <= datetime.now(timezone.utc): return False
        except ValueError:
            return False
    return entry.get("status", "active") == "active"


def cmd_check(args):
    rules = load_rules()
    # Blacklist wins on an exact identity collision.
    for kind in ("blacklist", "whitelist"):
        for entry in rules.get(kind, []):
            if entry_matches(args.identifier, entry):
                emit({"result": kind, "entry": entry,
                      "action": "deny_isolate_file_red" if kind == "blacklist" else "allow_with_injection_check",
                      "matching": "normalized_exact"})
                return 0
    emit({"result": "unlisted", "action": "grade_green_yellow_red", "matching": "none"})
    return 0


def append_jsonl(path: Path, record):
    path.parent.mkdir(parents=True, exist_ok=True)
    with Lock(path):
        with path.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            f.flush()
            os.fsync(f.fileno())


def cmd_record_verdict(args):
    rules = load_rules()
    ident = normalize_identifier(args.identifier, args.identifier_type)
    if not ident:
        raise ValueError("identifier must not be empty")
    if not args.case_key.strip():
        raise ValueError("case-key must not be empty")
    target = {"guilty": "blacklist", "pardon": "whitelist"}.get(args.verdict)
    entry = {"identifier": ident, "identifier_type": args.identifier_type,
             "defendant": args.defendant, "verdict": args.verdict,
             "case_key": args.case_key, "decided_at": args.decided_at or now(),
             "scope": args.scope, "status": "active" if target else "not_listed"}
    with Lock(RULES):
        rules = load_rules()
        rules["verdict_history"].append(entry)
        if target:
            other = "whitelist" if target == "blacklist" else "blacklist"
            rules[other] = [e for e in rules[other] if not entry_matches(ident, e)]
            rules[target] = [e for e in rules[target] if not entry_matches(ident, e)]
            rules[target].append(entry)
        elif args.verdict == "innocent":
            # Innocence clears only this case's provisional entry; it grants no trust.
            for kind in ("blacklist", "whitelist"):
                rules[kind] = [e for e in rules[kind] if e.get("case_key") != args.case_key]
        elif args.verdict == "delete":
            # Delete means remove matching policy entries; it is not a guilty verdict.
            for kind in ("blacklist", "whitelist"):
                rules[kind] = [e for e in rules[kind] if not entry_matches(ident, e)]
        rules["updated_at"] = now()
        atomic_json(RULES, rules)
    append_jsonl(AUDIT_DIR / "verdict-events.jsonl", {"event": "local_verdict_recorded", **entry,
                                                       "policy_sync": "local_only"})
    emit({"recorded": True, "policy_sync": "local_only", "court_sync": "not_performed",
          "list": target or "none", "entry": entry})
    return 0


def cmd_remove(args):
    rules = load_rules()
    removed = 0
    with Lock(RULES):
        rules = load_rules()
        for kind in ("blacklist", "whitelist"):
            before = len(rules[kind])
            rules[kind] = [e for e in rules[kind] if e.get("case_key") != args.case_key]
            removed += before - len(rules[kind])
        rules["updated_at"] = now()
        atomic_json(RULES, rules)
    append_jsonl(AUDIT_DIR / "verdict-events.jsonl", {"event": "policy_entries_removed", "case_key": args.case_key,
                                                       "removed": removed, "court_sync": "not_performed"})
    emit({"removed": removed, "policy_sync": "local_only", "court_sync": "not_performed",
          "note": "历史案件账本及裁决历史保留；法院同步需单独完成"})
    return 0


def cmd_file_local(args):
    case = {"caseKey": args.case_key, "defendant": args.defendant, "charge": args.charge,
            "evidence": args.evidence, "level": args.level, "recommendation": args.recommendation,
            "disposition": args.disposition, "sourceKey": args.source_key or None,
            "isTest": bool(args.test), "filed_at": now(), "status": "pending_sync"}
    if not args.case_key.strip(): raise ValueError("case-key must not be empty")
    CASES.parent.mkdir(parents=True, exist_ok=True)
    with Lock(CASES):
        existing = set()
        if CASES.exists():
            for n, line in enumerate(CASES.read_text(encoding="utf-8").splitlines(), 1):
                try:
                    old = json.loads(line)
                    if old.get("caseKey"): existing.add(old["caseKey"])
                except json.JSONDecodeError as exc:
                    raise ValueError(f"corrupt case ledger at line {n}; refusing append: {exc}") from exc
        if args.case_key in existing:
            emit({"filed": False, "deduped": True, "caseKey": args.case_key,
                  "court_sync": "not_performed"})
            return 0
        with CASES.open("a", encoding="utf-8") as f:
            f.write(json.dumps(case, ensure_ascii=False, sort_keys=True) + "\n")
            f.flush(); os.fsync(f.fileno())
    emit({"filed": True, "local_status": "pending_sync", "court_sync": "not_performed", "case": case})
    return 0


def skill_hashes():
    out = {}
    if not CUSTOM_SKILLS.exists(): return out
    for skill in sorted(CUSTOM_SKILLS.iterdir()):
        if not skill.is_dir() or skill.is_symlink(): continue
        h = hashlib.sha256(); files = 0
        for p in sorted(skill.rglob("*")):
            rel = p.relative_to(skill)
            if p.is_symlink() or not p.is_file(): continue
            if any(part in EXCLUDED_DIRS for part in rel.parts) or p.name in EXCLUDED_FILES or p.name.endswith((".pyc", ".tmp", ".lock")):
                continue
            h.update(rel.as_posix().encode("utf-8")); h.update(b"\0")
            with p.open("rb") as f:
                for chunk in iter(lambda: f.read(1024 * 1024), b""): h.update(chunk)
            files += 1
        out[skill.name] = {"sha256": h.hexdigest(), "files": files}
    return out


def cmd_scan(args):
    current = skill_hashes()
    if args.update_baseline:
        if not args.confirm_baseline_update:
            raise ValueError("baseline update requires --confirm-baseline-update after human review")
        atomic_json(BASELINE, {"version": 2, "updated_at": now(), "skills": current})
        emit({"baseline": "written", "skills": len(current), "findings": [], "human_confirmation": True})
        return 0
    base_doc = load_json(BASELINE, {"skills": {}})
    base = base_doc.get("skills", {})
    findings = []
    for name, info in current.items():
        if name not in base:
            findings.append({"caseKey": f"scan-new-skill-{name}", "defendant": name,
                "charge": "新增自定义技能未经检察官复核", "level": "yellow",
                "evidence": f"基线无此技能，现 {info['files']} 个纳入哈希的文件",
                "recommendation": "审计来源与权限后由法官裁决", "disposition": "暂停启用相关新能力待确认"})
        elif base[name].get("sha256") != info["sha256"]:
            findings.append({"caseKey": f"scan-changed-skill-{name}", "defendant": name,
                "charge": "自定义技能内容变更未经复核", "level": "yellow",
                "evidence": "文件哈希与基线不一致", "recommendation": "核对变更来源，合法则经确认更新基线",
                "disposition": "变更部分暂停信任待确认"})
    for name in base:
        if name not in current:
            findings.append({"caseKey": f"scan-removed-skill-{name}", "defendant": name,
                "charge": "自定义技能被移除", "level": "yellow", "evidence": "基线有、现不存在",
                "recommendation": "确认是否主动删除", "disposition": "记录待确认"})
    red_events = 0
    for p in sorted(AUDIT_DIR.glob("*.jsonl")) if AUDIT_DIR.exists() else []:
        if p.name in {"cases.jsonl", "verdict-events.jsonl"}: continue
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            try: e = json.loads(line)
            except json.JSONDecodeError: continue
            if e.get("risk_level") == "red" or e.get("level") == "red": red_events += 1
    rules = load_rules()
    black = {normalize_identifier(e.get("identifier", ""), e.get("identifier_type", "auto")) for e in rules["blacklist"]}
    white = {normalize_identifier(e.get("identifier", ""), e.get("identifier_type", "auto")) for e in rules["whitelist"]}
    conflicts = sorted(x for x in black & white if x)
    if conflicts:
        findings.append({"caseKey": "scan-list-conflict", "defendant": ",".join(conflicts),
            "charge": "黑白名单冲突", "level": "red", "evidence": "同一规范化标识同时在两名单",
            "recommendation": "提交法官裁决保留其一", "disposition": "冲突项按黑名单拒绝"})
    emit({"skills": len(current), "red_audit_events": red_events, "findings": findings,
          "scheduler": "not_implemented_run_manually"})
    return 0


def build_parser():
    ap = argparse.ArgumentParser(description="Dynamic Firewall local prosecutor helper")
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("check"); p.add_argument("identifier"); p.add_argument("--identifier-type", choices=["auto", "domain", "url", "sha256", "skill", "mcp"], default="auto"); p.set_defaults(fn=cmd_check)
    p = sub.add_parser("record-verdict")
    p.add_argument("--case-key", required=True); p.add_argument("--identifier", required=True)
    p.add_argument("--identifier-type", choices=["auto", "domain", "url", "sha256", "skill", "mcp"], default="auto")
    p.add_argument("--defendant", required=True); p.add_argument("--verdict", required=True, choices=["guilty", "innocent", "pardon", "delete"])
    p.add_argument("--decided-at", default=""); p.add_argument("--scope", default="同类项目"); p.set_defaults(fn=cmd_record_verdict)
    p = sub.add_parser("remove-case"); p.add_argument("--case-key", required=True); p.set_defaults(fn=cmd_remove)
    p = sub.add_parser("file-local")
    for a in ("case-key", "defendant", "charge", "evidence", "recommendation", "disposition"): p.add_argument(f"--{a}", required=True)
    p.add_argument("--source-key", default=""); p.add_argument("--level", required=True, choices=["yellow", "red"])
    p.add_argument("--test", action="store_true"); p.set_defaults(fn=cmd_file_local)
    p = sub.add_parser("scan"); p.add_argument("--update-baseline", action="store_true")
    p.add_argument("--confirm-baseline-update", action="store_true"); p.set_defaults(fn=cmd_scan)
    return ap


def main():
    args = build_parser().parse_args()
    try: return args.fn(args)
    except (OSError, ValueError, TimeoutError) as exc:
        emit({"error": str(exc), "status": "failed"})
        return 2

if __name__ == "__main__": sys.exit(main())
