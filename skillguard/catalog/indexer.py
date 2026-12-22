"""Build the catalog from local clones of skill repositories.

    skillguard catalog index SOURCES.json --repos DIR -o catalog.json.gz

``SOURCES.json`` lists the repositories to index and who publishes them.
Each repository must already be cloned under ``DIR/<owner>__<repo>``.
Nothing is downloaded here, so indexing is reproducible and offline.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import subprocess
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from ..insights import estimate_tokens, token_footprint
from ..models import Severity
from ..scanner import SKIP_DIRS, SkillScanner
from ..scanner import frontmatter_fields as parse_frontmatter
from .classify import classify
from .models import Catalog, Entry, Security, TokenCost

# Folders that hold test fixtures (deliberately broken skills), not real skills.
FIXTURE_DIRS = {"tests", "test", "fixtures", "__fixtures__", "testdata", "test-fixtures"}
# Skills a repository keeps for its own maintainers (".claude/skills/release-this-repo").
MAINTAINER_DIRS = {".claude", ".codex", ".cursor", ".agents", ".gemini"}
PUBLISHER_RANK = {"official": 0, "vendor": 1, "community": 2}
TRIGGER_PHRASE = re.compile(r"\b(use (this|it|when|for|whenever)|when (the )?user|triggers? (on|when)|invoke when|activate when|should be used)\b", re.IGNORECASE)
FRONTMATTER = re.compile(r"\A﻿?---\s*\n(.*?)\n---\s*(\n|\Z)", re.DOTALL)
SPDX_HINTS = [
    ("Apache-2.0", r"apache license,?\s+version 2\.0|apache-2\.0"),
    ("MIT", r"\bmit license\b|permission is hereby granted, free of charge"),
    ("BSD-3-Clause", r"redistribution and use in source and binary forms.*neither the name"),
    ("BSD-2-Clause", r"redistribution and use in source and binary forms"),
    ("GPL-3.0", r"gnu general public license.*version 3"),
    ("AGPL-3.0", r"gnu affero general public license"),
    ("MPL-2.0", r"mozilla public license.*2\.0"),
    ("CC-BY-4.0", r"creative commons attribution 4\.0|cc-by-4\.0"),
    ("CC-BY-SA-4.0", r"attribution-sharealike 4\.0|cc-by-sa-4\.0"),
    ("Unlicense", r"this is free and unencumbered software"),
    ("Proprietary", r"all rights reserved|proprietary"),
]


def detect_license(declared: str | None, *dirs: Path) -> str | None:
    if declared and len(declared) <= 40 and not re.search(r"complete terms|see |license\.txt", declared, re.I):
        return declared
    for d in dirs:
        for cand in sorted(d.glob("LICEN[SC]E*")) + sorted(d.glob("COPYING*")):
            if cand.is_file():
                text = cand.read_text(encoding="utf-8", errors="replace")[:4000].lower()
                text = re.sub(r"\s+", " ", text)
                for spdx, pattern in SPDX_HINTS:
                    if re.search(pattern, text):
                        return spdx
                return "See LICENSE"
    return declared or None


def _git(repo: Path, *args: str) -> str:
    try:
        return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


def _normalized_hash(text: str) -> str:
    return hashlib.sha256(re.sub(r"\s+", " ", text).strip().encode("utf-8")).hexdigest()[:16]


def find_skills(repo_dir: Path, include: list[str] | None = None) -> list[Path]:
    roots = [repo_dir / p for p in include] if include else [repo_dir]
    found: list[Path] = []
    for root in roots:
        for skill_md in sorted(root.rglob("SKILL.md")):
            rel = skill_md.relative_to(repo_dir).parts
            if set(rel) & SKIP_DIRS or set(p.lower() for p in rel[:-1]) & FIXTURE_DIRS:
                continue
            found.append(skill_md.parent)
    # A repository's own ".claude/skills" are usually for its maintainers, so drop
    # them when the repository publishes skills elsewhere. A starter kit that only
    # ships ".claude/skills" keeps them, because that folder is the product.
    public = [d for d in found if d.relative_to(repo_dir).parts[0] not in MAINTAINER_DIRS]
    return public or found


def index_skill(skill_dir: Path, repo_dir: Path, source: dict, scanner: SkillScanner, commit: str, updated: str) -> Entry | None:
    text = (skill_dir / "SKILL.md").read_text(encoding="utf-8", errors="replace")
    fields, body = parse_frontmatter(text)
    name = fields.get("name") or skill_dir.name
    description = (fields.get("description") or "").strip()
    if fields.get("when_to_use"):
        description = f"{description} {fields['when_to_use']}".strip()
    rel = skill_dir.relative_to(repo_dir).as_posix()
    rel = "" if rel == "." else rel

    technologies, domain, secondary = classify(name, description, body)
    footprint = token_footprint(skill_dir)
    report = scanner.scan(skill_dir)
    counts: dict[str, int] = {}
    for f in report.findings:
        counts[f.severity.name.lower()] = counts.get(f.severity.name.lower(), 0) + 1
    # The most severe finding of each rule; the report lists the most severe ones first.
    worst = {f.rule_id: (f.severity, f.rule_id, f.title) for f in reversed(report.findings) if f.severity >= Severity.MEDIUM}
    allowed = fields.get("allowed-tools", "")
    allowed_tools = [t.strip() for t in re.split(r",(?![^(]*\))|\s(?![^(]*\))", allowed.strip("[]")) if t.strip()]
    has_evals = any((skill_dir / d).is_dir() for d in ("evals", "eval", "tests", "test"))

    repo = source["repo"]
    return Entry(
        id=f"{repo}/{rel}" if rel else repo,
        name=name[:80],
        description=description[:1536],
        repo=repo,
        path=rel,
        url=f"https://github.com/{repo}/tree/{commit or 'HEAD'}/{rel}".rstrip("/"),
        commit=commit,
        updated=updated,
        publisher_type=source.get("publisher_type", "community"),
        license=detect_license(fields.get("license"), skill_dir, repo_dir),
        domain=domain,
        secondary_domain=secondary,
        technologies=technologies,
        # The listing cost is measured from the fully parsed name and description: the scanner's
        # simple frontmatter reader misses folded (>) and literal (|) descriptions.
        tokens=TokenCost(estimate_tokens(f"{name}: {description}"), footprint.body_tokens, footprint.reference_tokens, footprint.script_count),
        security=Security(report.score, report.verdict, counts, [f"{rid} {title}" for _, rid, title in sorted(worst.values(), reverse=True)[:5]]),
        allowed_tools=allowed_tools,
        has_trigger_phrase=bool(TRIGGER_PHRASE.search(description)),
        has_evals=has_evals,
        body_lines=body.count("\n") + 1,
        content_hash=_normalized_hash(text),
        vendor_of=list(source.get("vendor_of", [])),
    )


NEAR_DUPLICATE_SIMILARITY = 0.7
NEAR_DUPLICATE_SIZE_RATIO = 0.7


def _desc_terms(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]{3,}", text.lower()))


def _canonical_order(e: Entry):
    return (PUBLISHER_RANK.get(e.publisher_type, 9), len(e.path), e.id)


def mark_duplicates(entries: list[Entry]) -> None:
    """Fold mirrors into one canonical copy (official first, then vendor, then the shortest path).

    Exact mirrors share a content hash. Aggregator repositories often copy a
    skill and lightly edit it, so a skill with the same name, a description
    at least 70% similar and a body of similar size is folded too.
    """
    groups: dict[str, list[Entry]] = {}
    for e in entries:
        groups.setdefault(e.content_hash, []).append(e)
    for group in groups.values():
        if len(group) < 2:
            continue
        group.sort(key=_canonical_order)
        for e in group[1:]:
            e.duplicate_of = group[0].id

    by_name: dict[str, list[Entry]] = {}
    for e in entries:
        if e.duplicate_of is None:
            by_name.setdefault(e.name.lower(), []).append(e)
    for group in by_name.values():
        if len(group) < 2:
            continue
        group.sort(key=_canonical_order)
        kept: list[Entry] = []
        for e in group:
            terms = _desc_terms(e.description)
            for k in kept:
                kt = _desc_terms(k.description)
                sim = len(terms & kt) / len(terms | kt) if terms | kt else 1.0
                small, big = sorted((e.tokens.body, k.tokens.body))
                if sim >= NEAR_DUPLICATE_SIMILARITY and (big == 0 or small / big >= NEAR_DUPLICATE_SIZE_RATIO):
                    e.duplicate_of = k.id
                    break
            else:
                kept.append(e)


_SCANNER: SkillScanner | None = None


def _index_job(job: tuple[Path, Path, dict, str, str]) -> Entry | str:
    """Worker entry point: returns an Entry, or an error message."""
    global _SCANNER
    if _SCANNER is None:
        _SCANNER = SkillScanner(min_severity=Severity.LOW)
    skill_dir, repo_dir, source, commit, updated = job
    try:
        return index_skill(skill_dir, repo_dir, source, _SCANNER, commit, updated)
    except Exception as exc:  # A broken skill must not stop the whole build.
        return f"error {skill_dir}: {exc}"


def build_catalog(sources: list[dict], repos_dir: str | Path, progress=None, workers: int | None = None) -> Catalog:
    """Index every source. ``workers`` > 1 scans skills in parallel processes."""
    repos_dir = Path(repos_dir)
    workers = workers if workers is not None else min(os.cpu_count() or 1, 8)
    pool = ProcessPoolExecutor(workers) if workers > 1 else None
    entries: list[Entry] = []
    used_sources = []
    for source in sources:
        repo_dir = repos_dir / source["repo"].replace("/", "__")
        if not repo_dir.is_dir():
            if progress:
                progress(f"skip {source['repo']}: not cloned under {repos_dir}")
            continue
        commit = _git(repo_dir, "rev-parse", "HEAD")
        updated = _git(repo_dir, "log", "-1", "--format=%cs")
        jobs = [(d, repo_dir, source, commit, updated) for d in find_skills(repo_dir, source.get("include"))]
        results = pool.map(_index_job, jobs, chunksize=16) if pool else map(_index_job, jobs)
        seen_ids = set()
        for entry in results:
            if isinstance(entry, str):
                if progress:
                    progress(entry)
                continue
            if entry and entry.id not in seen_ids:
                seen_ids.add(entry.id)
                entries.append(entry)
        used_sources.append({**source, "commit": commit, "updated": updated, "skills": len(seen_ids)})
        if progress:
            progress(f"{source['repo']}: {len(seen_ids)} skills")
    if pool:
        pool.shutdown()
    mark_duplicates(entries)
    return Catalog(entries=entries, generated=dt.date.today().isoformat(), sources=used_sources)


def load_sources(path: str | Path) -> list[dict]:
    return json.loads(Path(path).read_text(encoding="utf-8"))["sources"]
