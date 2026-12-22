"""Output formats: human-readable text, JSON, Markdown (CI job summaries) and SARIF 2.1.0 (GitHub code scanning)."""

from __future__ import annotations

import json
import os
from pathlib import Path
from urllib.parse import quote

from . import __version__
from .models import Finding, ScanReport, Severity
from .rules import BY_ID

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


def _sarif_rule(rule_id: str, title: str, category: str, severity: Severity, remediation: str) -> dict:
    return {
        "id": rule_id,
        "name": title,
        "shortDescription": {"text": title},
        "help": {"text": remediation},
        "properties": {"category": category, "severity": severity.name.lower(),
                       "security-severity": _SECURITY_SEVERITY[severity], "tags": ["security", category]},
    }


def _sarif_id(finding: Finding) -> str:
    """The rule id, followed by the severity when it is not the usual one of the rule.

    Code scanning shows the security severity of an alert's rule and has none for a single
    alert. A finding that was lowered to "review" would look as bad as the ones that block.
    """
    check = BY_ID.get(finding.rule_id)
    return finding.rule_id if check and check.severity == finding.severity else f"{finding.rule_id}/{finding.severity.name.lower()}"


def to_sarif(reports: list[ScanReport], base: Path | None = None) -> str:
    base = (base or Path.cwd()).resolve()
    rules = {check.id: _sarif_rule(check.id, check.title, check.category, check.severity, check.remediation) for check in BY_ID.values()}
    results = []
    for report in reports:
        for f in report.findings:
            rule_id = _sarif_id(f)
            if rule_id not in rules:
                title = BY_ID[f.rule_id].title if f.rule_id in BY_ID else f.title
                rules[rule_id] = _sarif_rule(rule_id, title, f.category, f.severity, f.remediation)
            results.append(
                {
                    "ruleId": rule_id,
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
                "tool": {"driver": {"name": "SkillGuard", "version": __version__, "rules": list(rules.values())}},
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2)
