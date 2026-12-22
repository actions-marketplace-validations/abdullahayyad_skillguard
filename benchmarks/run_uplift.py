"""Measure the uplift of the public skills listed in benchmarks/uplift/skills.json.

    python benchmarks/run_uplift.py --repos ~/skill-repos [--trials 3] [--only getsentry-commit]

For each skill: clone its repository at the pinned commit (into --repos, reused
if present), refuse it if the security scan blocks it (unless the manifest gives a
hand-review reason in "scan_override"), run its tasks from
benchmarks/uplift/tasks/<task_dir>/evals.json with and without the skill
(`skillguard.uplift`), and write

* benchmarks/uplift/results/<task_dir>.json  full report (every run and grade)
* benchmarks/uplift/summary.json             one line per skill, used by the catalog

Runs go through a signed-in `claude` CLI (Claude subscription). Each skill has its
own cache under --cache-dir, so an interrupted run resumes, and editing code checks
regrades saved runs without new agent calls.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Agent transcripts can pick up the runner's identity (git config, home folder).
# Reports are committed to a public repository, so scrub both before writing.
# Not preceded by a word character, ":" or "/" so URL userinfo (postgres://user:pass@host) and
# "@decorators" are left alone.
EMAIL = re.compile(r"(?<![\w.:/%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
KEEP_EMAIL_DOMAINS = ("example.com", "example.org", "users.noreply.github.com", "anthropic.com")
HOME_PATH = re.compile(r"/(?:Users|home)/[^/\s\"']+")


def redact_text(text: str) -> str:
    def email(m: re.Match) -> str:
        return m.group(0) if m.group(0).lower().endswith(KEEP_EMAIL_DOMAINS) else "author@example.com"
    return HOME_PATH.sub("/home/user", EMAIL.sub(email, text))


def redact(value):
    """Replace personal email addresses and home folder paths in every string of a report."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, dict):
        return {redact(k) if isinstance(k, str) else k: redact(v) for k, v in value.items()}
    return value


sys.path.insert(0, str(ROOT))

from skillguard.llm_review import ReviewerUnavailableError, UsageLimitError  # noqa: E402
from skillguard.scanner import SkillScanner  # noqa: E402
from skillguard.uplift import (  # noqa: E402
    DEFAULT_TOOLS,
    ClaudeCodeAgent,
    ClaudeCodeJudge,
    format_report,
    load_evals,
    run_uplift,
)

UPLIFT = ROOT / "benchmarks" / "uplift"


def checkout(repo: str, commit: str, repos: Path) -> Path:
    dest = repos / repo.replace("/", "__")
    if not dest.exists():
        subprocess.run(["git", "clone", "--quiet", f"https://github.com/{repo}.git", str(dest)], check=True)
    head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True).stdout
    if not head.startswith(commit):
        subprocess.run(["git", "-C", str(dest), "fetch", "--quiet", "origin"], check=False)
        subprocess.run(["git", "-C", str(dest), "checkout", "--quiet", commit], check=True)
    return dest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repos", type=Path, required=True, help="Folder for repository clones")
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--model", default="claude-opus-5-5")
    parser.add_argument("--effort", default="medium")
    parser.add_argument("--only", action="append", help="task_dir to run (repeatable)")
    parser.add_argument("--cache-dir", type=Path, default=UPLIFT / "cache")
    args = parser.parse_args()

    manifest = json.loads((UPLIFT / "skills.json").read_text())
    args.repos.expanduser().mkdir(parents=True, exist_ok=True)
    args.cache_dir.mkdir(parents=True, exist_ok=True)
    (UPLIFT / "results").mkdir(exist_ok=True)
    summary_path = UPLIFT / "summary.json"
    summary = json.loads(summary_path.read_text()) if summary_path.exists() else {"skills": {}}

    agent = ClaudeCodeAgent(model=args.model, effort=args.effort, tools=list(DEFAULT_TOOLS))
    judge = ClaudeCodeJudge(model=args.model, effort="medium")
    for spec in manifest["skills"]:
        if args.only and spec["task_dir"] not in args.only:
            continue
        repo_dir = checkout(spec["repo"], spec["commit"], args.repos.expanduser())
        skill_dir = repo_dir / spec["path"]
        verdict = SkillScanner().scan(skill_dir).verdict
        if verdict == "block" and not spec.get("scan_override"):
            print(f"skip {spec['task_dir']}: blocked by the security scan", file=sys.stderr)
            continue
        if verdict == "block":
            # Reviewed by hand; the agent gets file tools only, so nothing in the skill can run.
            print(f"note {spec['task_dir']}: blocked by the scan, run anyway ({spec['scan_override']})", file=sys.stderr)
        name, evals = load_evals(skill_dir, UPLIFT / "tasks" / spec["task_dir"] / "evals.json")
        print(f"== {spec['task_dir']} ({name}): {len(evals)} tasks x {args.trials} trials x 2 arms", file=sys.stderr)
        try:
            report = run_uplift(skill_dir, evals, name, agent, judge, trials=args.trials,
                                cache=args.cache_dir / f"{spec['task_dir']}.jsonl",
                                progress=lambda m: print(f"  {m}", file=sys.stderr),
                                settings={"model": args.model, "effort": args.effort, "trials": args.trials,
                                          "tools": list(DEFAULT_TOOLS), "commit": spec["commit"]})
        except UsageLimitError as exc:
            print(f"usage limit reached ({exc}); rerun the same command later to resume", file=sys.stderr)
            return 3
        except ReviewerUnavailableError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        (UPLIFT / "results" / f"{spec['task_dir']}.json").write_text(json.dumps(redact(report), indent=2, ensure_ascii=False))
        print(format_report(report))
        summary["skills"][spec["catalog_id"]] = {
            "task_dir": spec["task_dir"],
            "commit": spec["commit"],
            "measured": date.today().isoformat(),
            "model": args.model,
            "effort": args.effort,
            "tasks": report["tasks"],
            "trials": args.trials,
            "verdict": report["verdict"],
            "uplift": round(report["uplift"], 3) if report["uplift"] is not None else None,
            "uplift_ci95": [round(x, 3) for x in report["uplift_ci95"]],
            "pass_rate_with": round(report["with_skill"]["pass_rate"] or 0, 3),
            "pass_rate_without": round(report["without_skill"]["pass_rate"] or 0, 3),
            "trigger_rate": report["with_skill"]["trigger_rate"],
            "tokens_with": round(report["with_skill"]["tokens"] or 0),
            "tokens_without": round(report["without_skill"]["tokens"] or 0),
            "errors": report["errors"],
        }
        summary_path.write_text(json.dumps(summary, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
