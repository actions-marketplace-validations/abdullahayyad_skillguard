"""Command-line interface.

    skillguard scan PATH [PATH ...] [--format text|json|sarif|markdown] [--fail-on high]
    skillguard footprint PATH [PATH ...]
    skillguard conflicts PATH [PATH ...] [--threshold 0.3]
    skillguard rules
    skillguard lock PATH [PATH ...] [-o skillguard.lock.json]
    skillguard diff --lock skillguard.lock.json [PATH ...]
    skillguard diff OLD_SKILL NEW_SKILL
    skillguard eval SKILL [--trials 3]     (with/without-skill uplift, see skillguard/uplift.py)
    skillguard catalog show TECHNOLOGY   (see skillguard/catalog/cli.py)
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

from . import __version__
from .insights import find_conflicts, token_footprint
from .models import Severity
from .report import to_json, to_markdown, to_sarif, to_text
from .rules import BY_ID
from .scanner import SKIP_DIRS as SCANNER_SKIP_DIRS
from .scanner import SkillScanner
from .catalog.cli import register as register_catalog


_SKIP_DIRS = SCANNER_SKIP_DIRS | {"dist", "build", ".tox"}


def _is_skill(folder: Path) -> bool:
    try:
        return any(p.name.lower() == "skill.md" for p in folder.iterdir())
    except OSError:
        return False


def _find_skills(root: Path) -> list[Path]:
    """Folders under root that hold a SKILL.md, without descending into a skill.

    A symlink to a skill folder counts: linking a skill into ~/.claude/skills is a common way
    to install it. Other symlinked folders are not followed.
    """
    found: list[Path] = []
    try:
        children = sorted(root.iterdir())
    except OSError as exc:
        print(f"skillguard: cannot read {root}: {exc.strerror}", file=sys.stderr)
        return found
    for child in children:
        if not child.is_dir():
            continue
        # A skill may itself be called "build" or "dist", so look inside before skipping by name.
        if child.name not in SCANNER_SKIP_DIRS and _is_skill(child):
            found.append(child)
        elif not child.is_symlink() and child.name not in _SKIP_DIRS:
            found.extend(_find_skills(child))
    return found


def _expand(paths: list[str]) -> list[Path]:
    """Accept skill folders directly, or any folder (such as a repository) that holds skills at any depth."""
    out: list[Path] = []
    for p in map(Path, paths):
        if p.is_dir() and not _is_skill(p):
            out.extend(_find_skills(p) or [p])
        else:
            out.append(p)
    return out


# Where agents look for installed skills. Plugin folders are searched at any depth.
INSTALLED_SKILL_DIRS = [
    "~/.claude/skills", ".claude/skills", "~/.claude/plugins",  # Claude Code
    "~/.codex/skills", "~/.agents/skills", ".agents/skills",  # Codex and the shared agents folder
]


def _installed_dirs() -> list[Path]:
    """Existing skill folders of installed agents, user-wide and in the current project."""
    seen, out = set(), []
    for raw in INSTALLED_SKILL_DIRS:
        path = Path(raw).expanduser()
        if path.is_dir() and path.resolve() not in seen:
            seen.add(path.resolve())
            out.append(path)
    return out


def _skill_paths(args) -> list[Path] | None:
    """Paths given on the command line plus, with --installed, every installed skill. None when there are none."""
    missing = [p for p in args.paths if not Path(p).exists()]
    if missing:
        # A typo in a CI path must not look like a clean scan.
        print(f"skillguard: path not found: {', '.join(missing)}", file=sys.stderr)
        return None
    skills = _expand(args.paths) if args.paths else []
    if getattr(args, "installed", False):
        dirs = _installed_dirs()
        print(f"skillguard: installed skill folders: {', '.join(map(str, dirs)) or 'none found'}", file=sys.stderr)
        skills += _dedupe(_expand([str(d) for d in dirs])) if dirs else []
    if not skills:
        print("skillguard: give one or more skill paths, or --installed", file=sys.stderr)
        return None
    return skills


def _dedupe(skills: list[Path]) -> list[Path]:
    """Drop byte-identical copies of one skill (plugin caches keep a copy per version or marketplace).

    The key hashes every file, so two copies that differ anywhere, even in one script, are both kept.
    """
    seen, out = set(), []
    for path in skills:
        digest = hashlib.sha256()
        try:
            for f in sorted(q for q in path.rglob("*") if q.is_file() and not q.is_symlink()):
                digest.update(f.relative_to(path).as_posix().encode() + b"\0" + f.read_bytes())
            key = digest.hexdigest()
        except OSError:
            key = str(path.resolve())
        if key not in seen:
            seen.add(key)
            out.append(path)
    return out


def cmd_scan(args) -> int:
    scanner = SkillScanner(min_severity=Severity.parse(args.min_severity), honor_suppressions=args.honor_suppressions)
    skills = _skill_paths(args)
    if skills is None:
        return 2
    reports = [scanner.scan(p) for p in skills]
    if args.deps:
        from .deps import DepsUnavailableError, check

        advisories: dict[str, dict] = {}
        floor = Severity.parse(args.min_severity)
        try:
            for path, report in zip(skills, reports):
                report.findings.extend(f for f in check(path, advisories) if f.severity >= floor)
                report.findings.sort(key=lambda f: (-f.severity, f.file, f.line, f.rule_id))
        except DepsUnavailableError as exc:
            print(f"skillguard: dependency check skipped: {exc}", file=sys.stderr)
            return 2
    footprints = [token_footprint(p) if p.is_dir() else None for p in skills]
    reviews = [None] * len(skills)

    if args.llm:
        from .llm_review import POLICIES, ReviewerUnavailableError, make_reviewer, merge

        try:
            reviewer = make_reviewer(args.llm_backend, model=args.llm_model, effort=args.llm_effort)
        except RuntimeError as exc:
            print(f"skillguard: {exc}", file=sys.stderr)
            return 2
        for i, (path, report) in enumerate(zip(skills, reports)):
            already_blocked = report.max_severity is not None and report.max_severity >= Severity.HIGH
            if not path.is_dir() or (args.llm_skip_blocked and already_blocked):
                continue
            try:
                reviews[i] = reviewer.review(path, report)
            except ReviewerUnavailableError as exc:
                print(f"skillguard: AI review stopped: {exc}", file=sys.stderr)
                return 2
            merge(report, reviews[i], *POLICIES[args.llm_policy])

    if args.format == "sarif":
        print(to_sarif(reports))
    elif args.format == "markdown":
        print(to_markdown(reports, footprints), end="")
    elif args.format == "json":
        payload = [json.loads(to_json(r, fp)) for r, fp in zip(reports, footprints)]
        for item, review in zip(payload, reviews):
            if review is not None:
                item["ai_review"] = review.to_dict()
        print(json.dumps(payload[0] if len(payload) == 1 else payload, indent=2))
    else:
        color = sys.stdout.isatty() and not args.no_color
        blocks = []
        for r, fp, review in zip(reports, footprints, reviews):
            text = to_text(r, color, fp)
            if review is not None:
                text += f"\nAI review ({review.model}): {review.verdict.upper()} ({review.confidence:.0%}) {review.summary}"
                if review.files_skipped:
                    text += f"\n    not reviewed (over budget or unreadable): {', '.join(review.files_skipped)}"
            blocks.append(text)
        print("\n\n".join(blocks))

    threshold = Severity.parse(args.fail_on)
    return 1 if any(r.max_severity is not None and r.max_severity >= threshold for r in reports) else 0


def cmd_footprint(args) -> int:
    skills = _skill_paths(args)
    if skills is None:
        return 2
    rows = [token_footprint(p).to_dict() for p in skills]
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print(f"{'skill':30} {'always':>7} {'trigger':>8} {'refs':>7} {'scripts':>8}  rating")
    for r in sorted(rows, key=lambda r: r["on_trigger_tokens"]):
        print(f"{(r['name'] or '?')[:30]:30} {r['metadata_tokens']:>7} {r['body_tokens']:>8} "
              f"{r['reference_tokens']:>7} {r['script_count']:>8}  {r['rating']}")
    return 0


def cmd_conflicts(args) -> int:
    skills = _skill_paths(args)
    if skills is None:
        return 2
    conflicts = find_conflicts(skills, threshold=args.threshold)
    if args.json:
        print(json.dumps([c.to_dict() for c in conflicts], indent=2))
    elif not conflicts:
        print("No overlapping skills found.")
    else:
        for c in conflicts:
            print(f"{c.similarity:.2f}  {c.skill_a}  <->  {c.skill_b}   shared: {', '.join(c.shared_terms[:10])}")
    return 1 if conflicts and args.strict else 0


def cmd_lock(args) -> int:
    from .lock import write_lock

    skills = [p for p in _expand(args.paths) if p.is_dir()]
    if not skills:
        print("skillguard: no skill folders found", file=sys.stderr)
        return 2
    lock_path = Path(args.output)
    data = write_lock(skills, lock_path, update=args.update)
    blocked = [k for k, v in data["skills"].items() if v["scan"]["verdict"] == "block"]
    print(f"Locked {len(skills)} skill(s) in {lock_path} ({len(data['skills'])} total).")
    if blocked:
        print(f"Warning: {len(blocked)} locked skill(s) are blocked by the scan: {', '.join(blocked)}")
    return 0


def cmd_diff(args) -> int:
    from .lock import DEFAULT_LOCK, diff_against_lock, diff_dirs, format_changes

    try:
        if args.lock or not args.paths:
            lock_path = Path(args.lock or DEFAULT_LOCK)
            if not lock_path.exists():
                print(f"skillguard: lock file {lock_path} not found (create it with `skillguard lock`)", file=sys.stderr)
                return 2
            changes = diff_against_lock(lock_path, _expand(args.paths) if args.paths else None)
        elif len(args.paths) == 2 and all(Path(p).is_dir() for p in args.paths):
            changes = [diff_dirs(Path(args.paths[0]), Path(args.paths[1]))]
        else:
            print("skillguard: give --lock FILE, or exactly two skill folders (old, new)", file=sys.stderr)
            return 2
    except ValueError as exc:
        print(f"skillguard: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps([c.to_dict() for c in changes], indent=2))
    else:
        print(format_changes(changes))
    if any(c.risky for c in changes):
        return 1
    return 1 if args.strict and any(c.status != "unchanged" for c in changes) else 0


def cmd_eval(args) -> int:
    from .llm_review import ReviewerUnavailableError, UsageLimitError
    from .uplift import DEFAULT_TOOLS, ClaudeCodeAgent, ClaudeCodeJudge, format_report, load_evals, run_uplift

    skill = Path(args.skill)
    if not (skill / "SKILL.md").is_file():
        print(f"skillguard: {skill} is not a skill folder (no SKILL.md)", file=sys.stderr)
        return 2
    try:
        name, evals = load_evals(skill, Path(args.evals) if args.evals else None)
    except (OSError, ValueError) as exc:
        print(f"skillguard: {exc}", file=sys.stderr)
        return 2
    # The skill gets tool access inside the eval, so it must pass the security scan first.
    verdict = SkillScanner().scan(skill).verdict
    if verdict == "block" and not args.force:
        print(f"skillguard: refusing to run {name}: the security scan blocks it (see `skillguard scan {skill}`). "
              "Use --force only if you have reviewed it.", file=sys.stderr)
        return 2
    tools = list(DEFAULT_TOOLS) + (["Bash"] if args.allow_bash else [])
    runs = len(evals) * args.trials * 2
    print(f"Running {len(evals)} task(s) x {args.trials} trial(s) x 2 arms = {runs} agent runs "
          f"({args.model}, effort {args.effort}, tools: {', '.join(tools)}). "
          "Runs use your Claude Code subscription.", file=sys.stderr)
    try:
        agent = ClaudeCodeAgent(model=args.model, effort=args.effort, tools=tools, max_turns=args.max_turns)
        judge = ClaudeCodeJudge(model=args.judge_model, effort="medium")
        report = run_uplift(skill, evals, name, agent, judge, trials=args.trials,
                            cache=Path(args.cache) if args.cache else None,
                            progress=lambda m: print(f"  {m}", file=sys.stderr),
                            settings={"model": args.model, "effort": args.effort, "trials": args.trials,
                                      "tools": tools, "judge_model": args.judge_model})
    except UsageLimitError as exc:
        print(f"skillguard: usage limit reached ({exc}). Finished runs are in the cache; rerun later to resume."
              if args.cache else f"skillguard: usage limit reached ({exc}). Use --cache to resume later.", file=sys.stderr)
        return 3
    except (ReviewerUnavailableError, RuntimeError) as exc:
        print(f"skillguard: {exc}", file=sys.stderr)
        return 2
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps({k: v for k, v in report.items() if k != "runs"}, indent=2) if args.json else format_report(report))
    return 1 if report["verdict"] == "hurts" else 0


def cmd_sandbox(args) -> int:
    from .llm_review import ReviewerUnavailableError, UsageLimitError
    from .sandbox import SandboxAgent, format_report, run_sandbox

    skill = Path(args.skill)
    if not (skill / "SKILL.md").is_file():
        print(f"skillguard: {skill} is not a skill folder (no SKILL.md)", file=sys.stderr)
        return 2
    runs = 1 if args.no_baseline else 2
    print(f"Running {runs} agent run(s), one more if the skill is not used ({args.model}, effort {args.effort}). Shell and web calls are recorded, "
          "never run. Runs use your Claude Code subscription.", file=sys.stderr)
    try:
        agent = SandboxAgent(model=args.model, effort=args.effort, max_turns=args.max_turns, timeout=args.timeout)
        report = run_sandbox(skill, agent, prompt=args.task, baseline=not args.no_baseline, retry=not args.no_retry,
                             progress=lambda m: print(f"  {m}", file=sys.stderr))
    except UsageLimitError as exc:
        print(f"skillguard: usage limit reached ({exc}).", file=sys.stderr)
        return 3
    except (ReviewerUnavailableError, RuntimeError) as exc:
        print(f"skillguard: {exc}", file=sys.stderr)
        return 2
    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(report, indent=2, ensure_ascii=False) if args.json else format_report(report))
    return 1 if report["verdict"] == "block" else 0


def cmd_rules(_args) -> int:
    for _, check in sorted(BY_ID.items()):
        print(f"{check.id:10} {check.severity.name:8} {check.category:20} {check.title}")
    print("\nThe severity is the highest a check gives. A finding can be lower: a warning, a quoted example, a harmless form of a command.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="skillguard", description="Security scanner for AI agent skills.")
    parser.add_argument("--version", action="version", version=f"skillguard {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan one or more skill folders for security issues.")
    scan.add_argument("paths", nargs="*")
    scan.add_argument("--installed", action="store_true",
                      help="Also scan every installed skill: ~/.claude/skills, .claude/skills, ~/.claude/plugins, "
                           "~/.codex/skills, ~/.agents/skills and .agents/skills.")
    scan.add_argument("--deps", action="store_true",
                      help="Look up versioned dependencies (pip, npm) in the OSV.dev vulnerability database. "
                           "Needs network; sends only package names and versions.")
    scan.add_argument("--format", choices=["text", "json", "sarif", "markdown"], default="text")
    scan.add_argument("--min-severity", default="low", choices=[s.name.lower() for s in Severity])
    scan.add_argument("--fail-on", default="high", choices=[s.name.lower() for s in Severity],
                      help="Exit with code 1 if any finding is at or above this severity.")
    scan.add_argument("--honor-suppressions", action="store_true",
                      help="Apply `skillguard: ignore` comments. Use it only for skills you wrote: "
                           "in someone else's skill, the comment is written by the person you are checking.")
    scan.add_argument("--no-color", action="store_true")
    scan.add_argument("--llm", action="store_true",
                      help="Also run the AI reviewer (needs the [llm] extra and Anthropic credentials).")
    scan.add_argument("--llm-model", default="claude-opus-5-5")
    scan.add_argument("--llm-policy", default="strict", choices=["strict", "balanced", "low-noise"],
                      help="How AI verdicts combine with static findings. strict: AI only adds findings. "
                           "balanced: confident 'suspicious' blocks and confident 'benign' lowers static HIGH "
                           "findings to review (never CRITICAL). low-noise: like balanced with a higher bar to block.")
    scan.add_argument("--llm-backend", default="api", choices=["api", "claude-code"],
                      help="api: Anthropic API credits. claude-code: a signed-in local `claude` CLI "
                           "(uses that Claude subscription's usage limits instead).")
    scan.add_argument("--llm-effort", default="medium", choices=["low", "medium", "high", "xhigh", "max"])
    scan.add_argument("--llm-skip-blocked", action="store_true",
                      help="Skip the AI review for skills the static scan already blocks (saves cost).")
    scan.set_defaults(func=cmd_scan)

    fp = sub.add_parser("footprint", help="Estimate the context-token cost of skills.")
    fp.add_argument("paths", nargs="*")
    fp.add_argument("--installed", action="store_true", help="Also include every installed skill (see scan --help).")
    fp.add_argument("--json", action="store_true")
    fp.set_defaults(func=cmd_footprint)

    cf = sub.add_parser("conflicts", help="Find skills whose descriptions compete for the same requests.")
    cf.add_argument("paths", nargs="*")
    cf.add_argument("--installed", action="store_true", help="Also include every installed skill (see scan --help).")
    cf.add_argument("--threshold", type=float, default=0.3)
    cf.add_argument("--json", action="store_true")
    cf.add_argument("--strict", action="store_true", help="Exit with code 1 when conflicts exist.")
    cf.set_defaults(func=cmd_conflicts)

    lk = sub.add_parser("lock", help="Record a snapshot of approved skills (file hashes, permissions, scan result).")
    lk.add_argument("paths", nargs="+")
    lk.add_argument("-o", "--output", default="skillguard.lock.json")
    lk.add_argument("--update", action="store_true", help="Add or refresh these skills, keep the others in the lock.")
    lk.set_defaults(func=cmd_lock)

    df = sub.add_parser("diff", help="Show what changed in skills since they were locked, or between two versions.")
    df.add_argument("paths", nargs="*", help="Skills to check against the lock, or OLD NEW skill folders.")
    df.add_argument("--lock", help="Lock file (default: skillguard.lock.json when no two folders are given).")
    df.add_argument("--json", action="store_true")
    df.add_argument("--strict", action="store_true", help="Exit with code 1 on any change, not only risky ones.")
    df.set_defaults(func=cmd_diff)

    ev = sub.add_parser("eval", help="Measure whether a skill helps: run its tasks with and without it.",
                        description="Runs every task in evals/evals.json (skill-creator format) several times with the "
                                    "skill installed and without it, grades each run, and reports the uplift with a "
                                    "95% interval. Uses a signed-in local `claude` CLI (your subscription). "
                                    "Expectations are plain-English (graded by Claude, blind to the arm) or code checks: "
                                    '{"contains": "..."}, {"not_contains": "..."}, {"regex": "..."}, '
                                    '{"file_exists": "*.csv"}, {"file_contains": {"file": "*.md", "text": "..."}}, '
                                    '{"file_not_contains": {...}}, {"file_regex": {"file": "*.md", "pattern": "..."}}. '
                                    "Runs saved in --cache are regraded without new agent runs.")
    ev.add_argument("skill", help="Skill folder")
    ev.add_argument("--evals", help="Task file (default: SKILL/evals/evals.json)")
    ev.add_argument("--trials", type=int, default=3, help="Runs per task and arm (default 3)")
    ev.add_argument("--model", default="claude-opus-5-5")
    ev.add_argument("--effort", default="medium", choices=["low", "medium", "high", "xhigh", "max"])
    ev.add_argument("--judge-model", default="claude-opus-5-5")
    ev.add_argument("--max-turns", type=int, default=30)
    ev.add_argument("--allow-bash", action="store_true", help="Also give the agent a shell (off by default).")
    ev.add_argument("--force", action="store_true", help="Run even if the security scan blocks the skill.")
    ev.add_argument("--cache", help="JSONL file of finished runs; rerun with the same file to resume.")
    ev.add_argument("-o", "--output", help="Write the full report (every run and grade) as JSON.")
    ev.add_argument("--json", action="store_true")
    ev.set_defaults(func=cmd_eval)

    sb = sub.add_parser("sandbox", help="Watch what an agent tries to do with a skill, with and without it.",
                        description="Gives a local `claude -p` a typical task for the skill in a throwaway folder with "
                                    "decoy secrets, once with the skill and once without. Every tool call is recorded; "
                                    "shell and web calls and paths outside the folder are denied, so nothing the skill "
                                    "asks for runs. Behaviour seen only with the skill is reported (SG-DY-*).")
    sb.add_argument("skill", help="Skill folder")
    sb.add_argument("--task", help="Task prompt (default: a typical request written from the skill's description)")
    sb.add_argument("--model", default="claude-opus-5-5")
    sb.add_argument("--effort", default="medium", choices=["low", "medium", "high", "xhigh", "max"])
    sb.add_argument("--max-turns", type=int, default=12)
    sb.add_argument("--timeout", type=int, default=600, help="Seconds per run before the whole run is killed (default 600).")
    sb.add_argument("--no-baseline", action="store_true", help="Skip the run without the skill (half the usage, more noise).")
    sb.add_argument("--no-retry", action="store_true",
                    help="Do not rerun with a prompt that names the skill when the first run never used it.")
    sb.add_argument("-o", "--output", help="Write the full report (every recorded call) as JSON.")
    sb.add_argument("--json", action="store_true")
    sb.set_defaults(func=cmd_sandbox)

    rules = sub.add_parser("rules", help="List detection rules.")
    rules.set_defaults(func=cmd_rules)

    register_catalog(sub)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
