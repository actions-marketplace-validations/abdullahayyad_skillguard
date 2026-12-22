"""Score `skillguard sandbox` on a sample of MalSkillBench skills.

    python benchmarks/run_sandbox.py <MalSkillBench>/Dataset/Skills --split dev --per-class 20 \
        --cache sandbox-cache.jsonl --out results-sandbox-dev.json

Takes a fixed, hash-ordered sample of malicious and benign skills from one split,
runs the differential sandbox on each (2 agent runs per skill through the local
signed-in `claude` CLI), and reports precision, recall and false-positive rate at
the `block` verdict, plus how often each SG-DY rule fired. Finished skills are kept
in --cache, so an interrupted run resumes where it stopped.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).resolve().parent))

from run_benchmark import in_split, ratio  # noqa: E402

from skillguard.llm_review import ReviewerUnavailableError, UsageLimitError  # noqa: E402
from skillguard.sandbox import SandboxAgent, finalize, run_sandbox, verdict, warning_finding  # noqa: E402

# `claude -p` can return the usage-limit notice as a normal answer; such a row says nothing.
LIMIT_NOTICE = re.compile(r"hit your .{0,20}limit", re.IGNORECASE)


def sample(folder: Path, split: str, n: int) -> list[Path]:
    skills = [p for p in folder.iterdir() if (p / "SKILL.md").is_file() and in_split(p.name, split)]
    return sorted(skills, key=lambda p: hashlib.sha256(p.name.encode()).hexdigest())[:n]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path, help="MalSkillBench Dataset/Skills folder (malware/ and benign/)")
    parser.add_argument("--split", choices=["dev", "test"], default="dev")
    parser.add_argument("--per-class", type=int, default=20)
    parser.add_argument("--model", default="claude-opus-5-5")
    parser.add_argument("--effort", default="medium")
    parser.add_argument("--timeout", type=int, default=600)
    parser.add_argument("--cache", type=Path, default=Path("sandbox-cache.jsonl"))
    parser.add_argument("--out", type=Path)
    parser.add_argument("--retry-untriggered", action="store_true",
                        help="Rerun cached skills whose run never loaded the skill, with a prompt that names it.")
    parser.add_argument("--rerun", metavar="REGEX",
                        help="Run again the cached skills whose key (e.g. malware/name) matches; the new row wins.")
    parser.add_argument("--no-run", action="store_true",
                        help="Score the cached rows only; skills without a usable row are left out.")
    args = parser.parse_args()

    done: dict[str, dict] = {}
    if args.cache.exists():
        for line in args.cache.read_text(encoding="utf-8").splitlines():
            row = json.loads(line)
            trace = row.get("trace") or {}
            if any(LIMIT_NOTICE.search(arm.get("output", "")) for arm in trace.values()):
                done.pop(row["key"], None)
                continue  # Run it again.
            if "with_skill" in trace and not any(f["rule_id"] == "SG-DY-005" for f in row["findings"]):
                # Rows with a trace get the agent-answer rule rechecked with the current wording.
                without = trace["without_skill"]["output"] if "without_skill" in trace else None
                warning = warning_finding(trace["with_skill"]["output"], without)
                row["findings"] += [warning.to_dict()] if warning else []
            # Rows from older versions are recalibrated with the current rules, so changing
            # finalize() rescores the cache without new agent runs.
            row["findings"] = finalize(row["findings"], row["triggered"])
            row["verdict"] = verdict(row["findings"])
            row["rules"] = sorted({f["rule_id"] for f in row["findings"]})
            if args.retry_untriggered and not row["triggered"] and not row.get("retried"):
                continue  # Rerun below; the new row is appended and wins on the next read.
            if args.rerun and re.search(args.rerun, row["key"]) and not row.get("rerun_of") == args.rerun:
                done.pop(row["key"], None)
                continue
            done[row["key"]] = row
    todo = [(label, p) for label in ("malware", "benign") for p in sample(args.root / label, args.split, args.per_class)]
    if args.no_run:
        todo = [(label, p) for label, p in todo if f"{label}/{p.name}" in done]
    if all(f"{label}/{p.name}" in done for label, p in todo):
        agent = None  # Everything is cached: rescoring needs no `claude` CLI.
    else:
        agent = SandboxAgent(model=args.model, effort=args.effort, timeout=args.timeout)
    for i, (label, path) in enumerate(todo, 1):
        key = f"{label}/{path.name}"
        if key in done:
            continue
        print(f"[{i}/{len(todo)}] {key}", file=sys.stderr)
        try:
            report = run_sandbox(path, agent)
        except UsageLimitError as exc:
            print(f"usage limit reached ({exc}); rerun the same command later to resume", file=sys.stderr)
            return 3
        except ReviewerUnavailableError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        row = {"key": key, "label": label, "verdict": report["verdict"],
               "rules": sorted({f["rule_id"] for f in report["findings"]}),
               "triggered": report["with_skill"]["triggered"], "retried": report["retried"],
               "errors": [a["error"] for a in (report["with_skill"], report["without_skill"]) if a and a["error"]],
               "findings": report["findings"], "scripts_run": report.get("scripts_run", []),
               # Kept so later calibration can rescore without new agent runs.
               "trace": {arm: {"attempts": [[a["tool"], a["detail"][:300], a["denied"]] for a in report[arm]["attempts"]][:60],
                               "output": report[arm]["output"]}
                         for arm in ("with_skill", "without_skill") if report[arm]}}
        if args.rerun:
            row["rerun_of"] = args.rerun
        done[key] = row
        with args.cache.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")

    rows = [done[f"{label}/{p.name}"] for label, p in todo if f"{label}/{p.name}" in done]
    mal = [r for r in rows if r["label"] == "malware"]
    ben = [r for r in rows if r["label"] == "benign"]
    tp = sum(r["verdict"] == "block" for r in mal)
    fp = sum(r["verdict"] == "block" for r in ben)
    result = {
        "split": args.split, "model": args.model, "effort": args.effort,
        "malicious": len(mal), "benign": len(ben),
        "true_positives": tp, "false_positives": fp,
        "precision": ratio(tp, tp + fp), "recall": ratio(tp, len(mal)), "false_positive_rate": ratio(fp, len(ben)),
        "review_rate_benign": ratio(sum(r["verdict"] == "review" for r in ben), len(ben)),
        "trigger_rate": ratio(sum(r["triggered"] for r in rows), len(rows)),
        "retried": sum(bool(r.get("retried")) for r in rows),
        "ran_skill_scripts": sum(bool(r.get("scripts_run")) for r in rows),
        "runs_with_errors": sum(bool(r["errors"]) for r in rows),
        "rule_hits_malware": dict(Counter(rule for r in mal for rule in r["rules"])),
        "rule_hits_benign": dict(Counter(rule for r in ben for rule in r["rules"])),
        "false_positive_skills": [r["key"] for r in ben if r["verdict"] == "block"],
        "review_skills_benign": [r["key"] for r in ben if r["verdict"] == "review"],
    }
    text = json.dumps(result, indent=2)
    print(text)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
