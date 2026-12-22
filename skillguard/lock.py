"""Detect skills that change after you approved them ("rug pulls").

A skill can be harmless on the day you install it and turn hostile in a later
update: new instructions, a new script, wider tool permissions. ``lock``
records a snapshot of each approved skill (a hash per file, its description,
its allowed tools, its scan result and token cost). ``diff`` compares the
skills on disk with that snapshot, or two versions of one skill with each
other, and says what changed and whether the change adds risk.

The idea comes from MCP tool pinning (Invariant mcp-scan) and package lock
files: trust is given to a specific version, not to a name.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .insights import token_footprint
from .models import Severity
from .scanner import ARCHIVE_EXTENSIONS, BINARY_EXTENSIONS, INSTRUCTION_EXTENSIONS, SkillScanner, parse_frontmatter

LOCK_VERSION = 1
DEFAULT_LOCK = "skillguard.lock.json"
SCRIPT_EXTENSIONS = {".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".ps1", ".bat", ".cmd"}
VERDICT_RANK = {"pass": 0, "review": 1, "block": 2}
MAX_DIFF_LINES = 80


# Installed packages are hashed too: "nothing changed" must cover code the scan does not read.
# Only folders that change on their own are left out.
UNLOCKED_DIRS = {".git", "__pycache__"}


def _files(root: Path) -> list[Path]:
    """Files, plus links to folders (whose target can be swapped)."""
    return sorted(p for p in root.rglob("*")
                  if (p.is_file() or p.is_symlink()) and not set(p.relative_to(root).parts) & UNLOCKED_DIRS)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    if path.is_symlink() and not path.is_file():
        h.update(b"link\0" + os.fsencode(os.readlink(path)))
        return h.hexdigest()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_script(rel: str) -> bool:
    """True for anything that can run. A program needs no extension: `bash setup` works."""
    path = Path(rel)
    suffix = path.suffix.lower()
    if suffix in SCRIPT_EXTENSIONS | BINARY_EXTENSIONS | ARCHIVE_EXTENSIONS:
        return True
    return suffix == "" and not re.match(r"(licen[sc]e|copying|notice|authors|readme|changelog|\.)", path.name, re.IGNORECASE)


def snapshot(skill_dir: str | Path) -> dict:
    """Everything needed to notice a later change, without storing the skill's text."""
    root = Path(skill_dir).resolve()
    files = {p.relative_to(root).as_posix(): _sha256(p) for p in _files(root)}
    tree = hashlib.sha256("".join(f"{k}\0{v}\n" for k, v in sorted(files.items())).encode()).hexdigest()
    skill_md = root / "SKILL.md"
    meta = parse_frontmatter(skill_md.read_text(encoding="utf-8", errors="replace")) if skill_md.exists() else None
    report = SkillScanner().scan(root)
    fp = token_footprint(root)
    return {
        "name": meta.name if meta else None,
        "description": meta.description if meta else None,
        "allowed_tools": sorted(meta.allowed_tools) if meta else [],
        "tree_sha256": tree,
        "files": files,
        "scan": {
            "verdict": report.verdict,
            "score": report.score,
            "findings": sorted({f"{f.rule_id} {f.severity.name}" for f in report.findings if f.severity >= Severity.MEDIUM}),
        },
        "tokens": {"metadata": fp.metadata_tokens, "body": fp.body_tokens, "references": fp.reference_tokens},
    }


def _key(path: Path, base: Path) -> str:
    try:
        return str(path.resolve().relative_to(base.resolve()))
    except ValueError:
        return str(path.resolve())


def write_lock(skill_dirs: list[Path], lock_path: Path, update: bool = False) -> dict:
    base = lock_path.resolve().parent
    data = read_lock(lock_path) if update and lock_path.exists() else {"skills": {}}
    data.update({
        "lock_version": LOCK_VERSION,
        "generated_by": f"skillguard {__version__}",
        "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
    })
    for d in skill_dirs:
        data["skills"][_key(d, base)] = snapshot(d)
    data["skills"] = dict(sorted(data["skills"].items()))
    lock_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return data


def read_lock(lock_path: Path) -> dict:
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    if data.get("lock_version") != LOCK_VERSION:
        raise ValueError(f"{lock_path}: unsupported lock_version {data.get('lock_version')!r}")
    return data


@dataclass
class SkillChange:
    key: str
    status: str  # unchanged | changed | added | missing
    risk: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    files_added: list[str] = field(default_factory=list)
    files_removed: list[str] = field(default_factory=list)
    files_modified: list[str] = field(default_factory=list)
    text_diff: list[str] = field(default_factory=list)

    @property
    def risky(self) -> bool:
        return bool(self.risk)

    def to_dict(self) -> dict:
        return {
            "skill": self.key, "status": self.status, "risky": self.risky, "risk": self.risk, "notes": self.notes,
            "files_added": self.files_added, "files_removed": self.files_removed,
            "files_modified": self.files_modified, "text_diff": self.text_diff,
        }


def compare(key: str, old: dict, new: dict, old_dir: Path | None = None, new_dir: Path | None = None) -> SkillChange:
    """Compare two snapshots. With both folders given, also show a line diff of changed instruction files."""
    if old["tree_sha256"] == new["tree_sha256"]:
        return SkillChange(key, "unchanged")
    change = SkillChange(key, "changed")
    of, nf = old["files"], new["files"]
    change.files_added = sorted(set(nf) - set(of))
    change.files_removed = sorted(set(of) - set(nf))
    change.files_modified = sorted(k for k in set(of) & set(nf) if of[k] != nf[k])

    new_scripts = [f for f in change.files_added if _is_script(f)]
    if new_scripts:
        change.risk.append(f"new script(s): {', '.join(new_scripts)}")
    changed_scripts = [f for f in change.files_modified if _is_script(f)]
    if changed_scripts:
        change.risk.append(f"script(s) changed: {', '.join(changed_scripts)}")
    widened = sorted(set(new["allowed_tools"]) - set(old["allowed_tools"]))
    if widened:
        change.risk.append(f"allowed-tools widened: {', '.join(widened)}")
    if VERDICT_RANK.get(new["scan"]["verdict"], 0) > VERDICT_RANK.get(old["scan"]["verdict"], 0):
        change.risk.append(f"scan verdict worsened: {old['scan']['verdict']} -> {new['scan']['verdict']}")
    new_findings = sorted(set(new["scan"]["findings"]) - set(old["scan"]["findings"]))
    if new_findings:
        target = change.risk if any(f.endswith(("HIGH", "CRITICAL")) for f in new_findings) else change.notes
        target.append(f"new findings: {', '.join(new_findings)}")

    if old["description"] != new["description"]:
        change.notes.append("description changed (affects when the agent loads the skill)")
    if old["name"] != new["name"]:
        change.notes.append(f"name changed: {old['name']} -> {new['name']}")
    if "SKILL.md" in change.files_modified:
        change.notes.append("SKILL.md instructions changed")
    for tier in ("metadata", "body", "references"):
        a, b = old["tokens"][tier], new["tokens"][tier]
        if a != b and abs(b - a) >= max(50, a // 5):
            change.notes.append(f"{tier} tokens {a:,} -> {b:,}")

    if old_dir is not None and new_dir is not None:
        for rel in change.files_modified:
            if Path(rel).suffix.lower() in INSTRUCTION_EXTENSIONS or _is_script(rel):
                a = (old_dir / rel).read_text(encoding="utf-8", errors="replace").splitlines()
                b = (new_dir / rel).read_text(encoding="utf-8", errors="replace").splitlines()
                change.text_diff.extend(difflib.unified_diff(a, b, f"old/{rel}", f"new/{rel}", lineterm="", n=1))
        if len(change.text_diff) > MAX_DIFF_LINES:
            hidden = len(change.text_diff) - MAX_DIFF_LINES
            change.text_diff = change.text_diff[:MAX_DIFF_LINES] + [f"... {hidden} more diff lines"]
    return change


def diff_against_lock(lock_path: Path, skill_dirs: list[Path] | None = None) -> list[SkillChange]:
    data = read_lock(lock_path)
    base = lock_path.resolve().parent
    locked: dict = data["skills"]
    if skill_dirs is None:
        current = {k: (base / k if not Path(k).is_absolute() else Path(k)) for k in locked}
    else:
        current = {_key(d, base): d for d in skill_dirs}
    changes = []
    for key in sorted(set(locked) | set(current)):
        path = current.get(key)
        if key not in locked:
            changes.append(SkillChange(key, "added", risk=["not in the lock file: review before use"]))
        elif path is None:
            continue  # a subset was requested; skills not asked about are not reported
        elif not path.is_dir():
            changes.append(SkillChange(key, "missing", notes=["locked skill not found on disk"]))
        else:
            changes.append(compare(key, locked[key], snapshot(path)))
    return changes


def diff_dirs(old_dir: Path, new_dir: Path) -> SkillChange:
    return compare(new_dir.name, snapshot(old_dir), snapshot(new_dir), old_dir.resolve(), new_dir.resolve())


def format_changes(changes: list[SkillChange]) -> str:
    lines = []
    for c in changes:
        mark = {"unchanged": "ok     ", "missing": "missing", "added": "NEW    "}.get(c.status, "RISKY  " if c.risky else "changed")
        lines.append(f"{mark}  {c.key}")
        for r in c.risk:
            lines.append(f"    ! {r}")
        for n in c.notes:
            lines.append(f"    - {n}")
        for label, items in (("added", c.files_added), ("removed", c.files_removed), ("modified", c.files_modified)):
            if items:
                lines.append(f"    {label}: {', '.join(items[:12])}{' ...' if len(items) > 12 else ''}")
        lines.extend("      " + d for d in c.text_diff)
    changed = [c for c in changes if c.status != "unchanged"]
    risky = [c for c in changes if c.risky]
    lines.append(f"\n{len(changes)} skill(s): {len(changes) - len(changed)} unchanged, {len(changed)} changed, {len(risky)} risky")
    return "\n".join(lines)
