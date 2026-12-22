"""Output formats: human-readable text, JSON, Markdown (CI job summaries) and SARIF 2.1.0 (GitHub code scanning)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .models import ScanReport, Severity
from .rules import RULES

_COLORS = {
    Severity.CRITICAL: "\033[1;31m",
    Severity.HIGH: "\033[31m",
    Severity.MEDIUM: "\033[33m",
    Severity.LOW: "\033[36m",
    Severity.INFO: "\033[37m",
}
_RESET = "\033[0m"
_SARIF_LEVEL = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
    Severity.INFO: "note",
}


def to_text(report: ScanReport, color: bool = True, footprint=None) -> str:
    def paint(sev: Severity, s: str) -> str:
        return f"{_COLORS[sev]}{s}{_RESET}" if color else s

    lines = [
        f"SkillGuard {__version__}  |  {report.metadata.name or report.skill_path}",
        f"Files scanned: {report.files_scanned}   Findings: {len(report.findings)}   "
        f"Trust score: {report.score}/100   Verdict: {report.verdict.upper()}",
    ]
    if footprint is not None:
        lines.append(
            f"Token footprint: ~{footprint.metadata_tokens} always loaded, ~{footprint.body_tokens} on trigger, "
            f"~{footprint.reference_tokens} in references ({footprint.rating})"
        )
    lines.append("")
    for f in report.findings:
        tag = paint(f.severity, f"[{f.severity.name}]")
        lines.append(f"{tag} {f.rule_id} {f.title}  ({f.file}:{f.line})")
        lines.append(f"    evidence: {f.evidence}")
        lines.append(f"    fix:      {f.remediation}")
    if not report.findings:
        lines.append("No issues found.")
    return "\n".join(lines)


_VERDICT_MARK = {"pass": "✅ pass", "review": "⚠️ review", "block": "⛔ block"}


def _md(text) -> str:
    # Escape table pipes and HTML, so evidence such as "<!-- hidden -->" stays visible.
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("|", "\\|").replace("\n", " ")


def to_markdown(reports: list[ScanReport], footprints=None, max_findings: int = 10) -> str:
    """A summary table plus the serious findings, for GitHub job summaries and PR comments."""
    footprints = footprints or [None] * len(reports)
    counts = {v: sum(r.verdict == v for r in reports) for v in ("pass", "review", "block")}
    lines = [
        f"## SkillGuard scan: {len(reports)} skill{'s' if len(reports) != 1 else ''}",
        "",
        f"{counts['block']} blocked, {counts['review']} to review, {counts['pass']} passed.",
        "",
        "| Skill | Verdict | Trust score | Findings | Tokens always loaded / on trigger |",
        "|---|---|---|---|---|",
    ]
    order = {"block": 0, "review": 1, "pass": 2}
    rows = sorted(zip(reports, footprints), key=lambda rf: (order[rf[0].verdict], rf[0].score))
    for r, fp in rows:
        tokens = f"{fp.metadata_tokens} / {fp.body_tokens}" if fp is not None else "-"
        lines.append(f"| {_md(r.metadata.name or r.skill_path)} | {_VERDICT_MARK[r.verdict]} | {r.score}/100 | "
                     f"{len(r.findings)} | {tokens} |")
    serious = [(r, f) for r, _ in rows for f in r.findings if f.severity >= Severity.MEDIUM]
    if serious:
        lines += ["", "### Findings to look at", "", "| Severity | Skill | Rule | Where | Evidence |", "|---|---|---|---|---|"]
        for r, f in serious[:max_findings]:
            evidence = f.evidence if len(f.evidence) <= 120 else f.evidence[:117] + "..."
            lines.append(f"| {f.severity.name} | {_md(r.metadata.name or r.skill_path)} | {f.rule_id} {_md(f.title)} | "
                         f"`{_md(f.file)}:{f.line}` | {_md(evidence)} |")
        if len(serious) > max_findings:
            lines.append(f"\n{len(serious) - max_findings} more medium or higher findings are in the full report.")
    lines += ["", f"<sub>SkillGuard {__version__}. A pass means no known bad patterns, not proof of safety.</sub>"]
    return "\n".join(lines) + "\n"


def to_json(report: ScanReport, footprint=None) -> str:
    data = report.to_dict()
    if footprint is not None:
        data["token_footprint"] = footprint.to_dict()
    return json.dumps(data, indent=2)


def _sarif_uri(report: ScanReport, file: str, base: Path) -> str:
    """Path of a finding relative to the folder the scan ran in, as code scanning needs it.

    Without the skill's own folder, findings of every skill would land on one "SKILL.md".
    """
    root = Path(report.skill_path)
    if root.is_file():
        root = root.parent
    path = root / "SKILL.md" if file == "." else root / file
    # normpath, not resolve: a finding about a symlink belongs to the link, not to its target.
    path = Path(os.path.normpath(path))
    return quote(path.relative_to(base).as_posix()) if path.is_relative_to(base) else path.as_uri()


# GitHub sorts code scanning alerts by this number.
_SECURITY_SEVERITY = {Severity.CRITICAL: "9.5", Severity.HIGH: "8.0", Severity.MEDIUM: "5.0", Severity.LOW: "2.0", Severity.INFO: "0.0"}


def to_sarif(reports: list[ScanReport], base: Path | None = None) -> str:
    base = (base or Path.cwd()).resolve()
    rules_meta = [
        {
            "id": r.id,
            "name": r.title,
            "shortDescription": {"text": r.title},
            "help": {"text": r.remediation},
            "properties": {"category": r.category, "severity": r.severity.name.lower(),
                           "security-severity": _SECURITY_SEVERITY[r.severity], "tags": ["security", r.category]},
        }
        for r in RULES
    ]
    # Structure, capability-chain, dependency and AI findings are not line rules; describe the ones that occur.
    known = {r.id for r in RULES}
    for f in (f for report in reports for f in report.findings):
        if f.rule_id not in known:
            known.add(f.rule_id)
            rules_meta.append({"id": f.rule_id, "name": f.title, "shortDescription": {"text": f.title},
                               "help": {"text": f.remediation},
                               "properties": {"category": f.category, "severity": f.severity.name.lower(),
                                              "security-severity": _SECURITY_SEVERITY[f.severity],
                                              "tags": ["security", f.category]}})
    results = []
    for report in reports:
        for f in report.findings:
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": _SARIF_LEVEL[f.severity],
                    "message": {"text": f"{f.title}: {f.evidence}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": _sarif_uri(report, f.file, base)},
                                "region": {"startLine": max(1, f.line)},
                            }
                        }
                    ],
                }
            )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "SkillGuard", "version": __version__, "rules": rules_meta}},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
