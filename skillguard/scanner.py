"""Static scanner for agent skill folders (SKILL.md + bundled resources)."""

from __future__ import annotations

import os
import re
import unicodedata
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from itertools import takewhile
from pathlib import Path, PurePosixPath

from . import commands, dataflow, glyphs, lookalike
from .context import CLEAR, in_comment, mention
from .document import MAX_FILE_BYTES, FileText, Line, blocks, chunks, markdown_lines, plain_lines, read_file
from .models import Finding, ScanReport, Severity, SkillMetadata
from .prefilter import Words
from .rules import ANY, BY_ID, CAPABILITIES, CODE, INSTRUCTIONS, RULES, Rule

INSTRUCTION_EXTENSIONS = {".md", ".markdown", ".txt", ".rst", ".mdx"}
CODE_EXTENSIONS = {
    ".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".rb", ".pl",
    ".ps1", ".bat", ".cmd", ".php", ".go", ".rs", ".lua", ".yaml", ".yml", ".json", ".toml",
}
BINARY_EXTENSIONS = {".exe", ".dll", ".so", ".dylib", ".bin", ".jar", ".class", ".pyc", ".app", ".msi", ".deb", ".rpm"}
ARCHIVE_EXTENSIONS = {".zip", ".tar", ".gz", ".tgz", ".bz2", ".xz", ".7z", ".rar", ".whl", ".skill"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
# Text that is neither instructions nor a known script type (HTML, CSV, "setup" without a
# shebang). An agent can still be told to run or follow it, so the rules that need no
# context apply, plus the plainest prompt-injection rule.
OTHER = "other"
MAX_COMMAND = 2000  # Longest line read as an install command.
OTHER_RULES = {"SG-PI-001"}
# Instruction rules that also apply inside a code fence: the model reads fenced text too. A fence that
# holds text, such as a prompt, is read with all rules about what the agent is told.
FENCE_RULES = {"SG-PI-001"}
TEXT_FENCE_CATEGORIES = {"prompt-injection", "data-exfiltration"}

# "Do not wait, run it without approval": a stray negation is part of the attack, so only a clear warning counts.
CLEAR_ONLY = {"SG-PI-003"}
# Security references label their bad examples ("// DANGEROUS: eval executes arbitrary code",
# "# Attacker sends:"). A label comment covers the code lines that follow it, up to
# the end of the block or a comment with a safe label ("# SAFE: ...").
UNSAFE_LABEL = re.compile(r"\b(dangerous|vulnerable|insecure|unsafe|bad|incorrect|wrong|attacker\w*|malicious|exploit\w*|"
                          r"injection|payload|rce|don'?t|avoid|never)\b|\u274c", re.IGNORECASE)
SAFE_LABEL = re.compile(r"\b(safe|safer|secure|good|correct|fixed|better|mitigation)\b|\u2705", re.IGNORECASE)
COMMENT_LINE = re.compile(r"^\s*(#|//|--|/\*|\*)")
# The environment that a script prepares for a program it starts, usually to keep secrets out of it.
CHILD_ENV = re.compile(r"\benv\w*\s*=\s*\{[^\n]*\bos\.environ\.items\(\)")
# A range of hidden characters in a pattern, such as [\\u202a-\\u202e] typed as the characters themselves.
HIDDEN_RANGE = re.compile(f"(?:{glyphs.INVISIBLE.pattern})-(?:{glyphs.INVISIBLE.pattern})")
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?|examples?/malicious)(/|$)|(^|/)test_[^/]*$|_test\.[a-z]+$|TEST[^/]*\.md$", re.IGNORECASE)
SUPPRESS = re.compile(r"skillguard:\s*ignore(?:\s+([A-Z0-9,\- ]+))?", re.IGNORECASE)
FRONTMATTER = re.compile(r"\A\ufeff?---\s*\n(.*?)\n---\s*(\n|\Z)", re.DOTALL)


def frontmatter_fields(text: str) -> tuple[dict[str, str], str]:
    """Parse the YAML subset used by SKILL.md: (top-level string fields, body).

    Handles folded (>) and literal (|) block scalars, plain multi-line values and
    block lists, which become a comma-separated string.
    """
    match = FRONTMATTER.match(text)
    if not match:
        return {}, text
    fields: dict[str, str] = {}
    lines = match.group(1).splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i]
        i += 1
        if not raw or raw[0] in " \t#" or ":" not in raw:
            continue
        key, _, value = raw.partition(":")
        key, value = key.strip().strip("'\"").lower(), value.strip()
        block: list[str] = []
        # A block list may start at the same indentation as its key.
        while i < len(lines) and (not lines[i].strip() or lines[i][0] in " \t" or (not value and lines[i].startswith("- "))):
            block.append(lines[i].strip())
            i += 1
        items = [b for b in block if b]
        if not value and items and all(b.startswith("- ") for b in items):
            value = ", ".join(b[2:].strip().strip("'\"") for b in items)
        elif value[:1] in {">", "|"} or (not value and block):
            value = ("\n" if value[:1] == "|" else " ").join(items).strip()
        elif items:
            value = " ".join([value, *items])  # Plain multi-line scalar or flow list.
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        fields[key] = value.strip()
    return fields, text[match.end():]


def parse_frontmatter(text: str) -> SkillMetadata:
    """The frontmatter fields the scanner uses."""
    if not FRONTMATTER.match(text):
        return SkillMetadata()
    fields, _ = frontmatter_fields(text)
    tools = re.findall(r"[^\s,()\[\]'\"]+(?:\([^)]*\))?", fields.get("allowed-tools", ""))
    return SkillMetadata(name=fields.get("name"), description=fields.get("description"),
                         allowed_tools=tools, has_frontmatter=True)


def _file_scope(path: Path, text: str) -> str:
    ext = path.suffix.lower()
    if ext in INSTRUCTION_EXTENSIONS:
        return INSTRUCTIONS
    if ext in CODE_EXTENSIONS or text.startswith("#!"):
        return CODE
    return OTHER


def _suppressed(line: str, rule_id: str) -> bool:
    match = SUPPRESS.search(line)
    if not match:
        return False
    ids = re.findall(r"SG-[A-Z]{2}-\d{3}", match.group(1) or "", re.IGNORECASE)
    return not ids or rule_id in {i.upper() for i in ids}


def _titled(title: str, reason: str) -> str:
    return f"{title} ({reason})" if reason else title


def _finding(check_id: str, file: str, line: int, evidence: str, severity: Severity | None = None, reason: str = "",
             fix: str | None = None) -> Finding:
    """A finding with the words of its entry in ``rules``, at the severity given there unless told otherwise."""
    check = BY_ID[check_id]
    return Finding(check.id, _titled(check.title, reason), check.category, check.severity if severity is None else severity,
                   file, line, evidence, fix or check.remediation)


def _snippet(line: str, limit: int = 160) -> str:
    clean = glyphs.INVISIBLE.sub("\u2423", glyphs.SELECTORS.sub("\u2423", line.strip()))
    return clean if len(clean) <= limit else clean[: limit - 3] + "..."


@dataclass(frozen=True)
class _File:
    """A readable file and how its text counts."""

    rel: str
    scope: str
    suffix: str | None  # Tells how comments look; None in Markdown, where any language can be fenced.
    is_test: bool
    mentioned: bool  # A test file that the skill tells the agent to use.
    reference_doc: bool
    lines: list[Line]

    @property
    def loaded(self) -> bool:
        """Whether Claude Code runs the !`commands` and hooks in this file when it loads it."""
        path = PurePosixPath(self.rel)
        return path.name.lower() == "skill.md" or path.parent.name in ("commands", "agents")


@dataclass(frozen=True)
class _Unit:
    """Text that rules read as one: a line, or a paragraph or command that spans several lines."""

    file: _File
    text: str  # As a model reads it, see ``glyphs``.
    raw: str
    scope: str
    fenced: bool
    labelled: bool  # Inside a block that a comment labels as a bad example.
    line_at: Callable[[int], int]
    skip: frozenset[str] = frozenset()  # Rules that already matched here.
    text_fence: bool = False

    def reads(self, rule: Rule) -> bool:
        """Whether a rule is meant for this kind of text."""
        if rule.scope in (ANY, self.scope):
            return True
        if self.fenced:
            return rule.id in FENCE_RULES or (self.text_fence and rule.category in TEXT_FENCE_CATEGORIES)
        return self.scope == OTHER and rule.id in OTHER_RULES


class SkillScanner:
    """Scan skill folders.

    ``honor_suppressions`` applies ``skillguard: ignore`` comments. It is off by default: the
    comment is written by the skill's author, who is exactly who the scan does not trust yet.
    """

    def __init__(self, rules: list[Rule] | None = None, min_severity: Severity = Severity.INFO,
                 honor_suppressions: bool = False):
        self.rules = rules if rules is not None else RULES
        self.min_severity = min_severity
        self.honor_suppressions = honor_suppressions

    # -- public API -------------------------------------------------------
    def scan(self, skill_path: str | os.PathLike) -> ScanReport:
        root = Path(skill_path).resolve()
        findings: list[Finding] = []
        if root.is_file():
            files, root_dir = [root], root.parent
        else:
            files, root_dir = list(self._walk(root, findings)), root

        self._caps: dict[str, dict[str, tuple[int, str]]] = {}  # Capability -> file -> first line that shows it.
        texts = {path: read_file(path) for path in files if not path.is_symlink()}
        self._mentions = self._mentioned_names(files, texts, root_dir)

        skill_md = next((f for f in files if f.name.lower() == "skill.md"), None)
        metadata = SkillMetadata()
        if skill_md is None:
            findings.append(_finding("SG-ST-001", ".", 0, "No SKILL.md found; this folder is not a valid skill."))
        else:
            content = texts[skill_md] if skill_md in texts else read_file(skill_md)
            metadata = parse_frontmatter(content.text or "")
            if not metadata.has_frontmatter or not metadata.name or not metadata.description:
                findings.append(_finding("SG-ST-002", skill_md.relative_to(root_dir).as_posix(), 0,
                                         "SKILL.md is missing name or description frontmatter."))

        readable = [self._open(path, root_dir, texts.get(path), findings) for path in files]
        findings.extend(self._match([file for file in readable if file is not None]))

        # The line rule sees "allowed-tools: Bash"; a YAML list spreads it over several lines.
        if skill_md is not None and {"Bash", "*"} & set(metadata.allowed_tools) \
                and not any(f.rule_id == "SG-PE-004" for f in findings):
            findings.append(_finding("SG-PE-004", skill_md.relative_to(root_dir).as_posix(), 0,
                                     "allowed-tools: " + ", ".join(metadata.allowed_tools)))

        findings.extend(self._correlate())
        findings.extend(self._flows(texts, root_dir))
        findings = [f for f in findings if f.severity >= self.min_severity]
        findings.sort(key=lambda f: (-f.severity, f.file, f.line, f.rule_id))
        return ScanReport(str(root), metadata, len(files), findings)

    # -- internals ----------------------------------------------------------
    def _walk(self, root: Path, findings: list[Finding]):
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            for name in sorted(SKIP_DIRS.intersection(dirnames)):
                findings.extend(self._skipped_dir(Path(dirpath) / name, root))
            # Symlinked directories are not followed, but they are reported.
            for name in sorted(d for d in dirnames if (Path(dirpath) / d).is_symlink()):
                yield Path(dirpath) / name
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for name in sorted(filenames):
                yield Path(dirpath) / name

    def _skipped_dir(self, folder: Path, root: Path) -> list[Finding]:
        """Folders that are not scanned are reported, so a payload cannot hide in one unseen."""
        if folder.is_symlink():
            return []  # Reported as a symlink.
        rel = folder.relative_to(root).as_posix()
        if folder.name == ".git":
            hooks = [p for p in (folder / "hooks").glob("*") if p.suffix != ".sample"]
            if not hooks:
                return []
            return [_finding("SG-ST-006", rel, 0, f"Git hooks run on git commands: {', '.join(sorted(p.name for p in hooks)[:5])}",
                             fix="Remove .git/hooks from the skill, or review the hooks by hand.")]
        if folder.name == "__pycache__":
            # Python normally rebuilds a .pyc that does not match its source. An unchecked one
            # (PEP 552 flags = 1) always runs, whatever the reviewed source says.
            for pyc in sorted(folder.glob("*.pyc")):
                try:
                    with pyc.open("rb") as fh:
                        unchecked = fh.read(8)[4:8] == b"\x01\0\0\0"
                except OSError:
                    continue
                if unchecked:
                    return [_finding("SG-ST-008", f"{rel}/{pyc.name}", 0, "This .pyc runs instead of the .py file, even when they differ.")]
            return []
        count = sum(len(names) for _, _, names in os.walk(folder))
        if not count:
            return []
        return [_finding("SG-ST-006", rel, 0, f"{count:,} file(s) in {folder.name} were not scanned.")]

    @staticmethod
    def _mentioned_names(files: list[Path], texts: dict, root: Path) -> set[str]:
        """Names of test files that the skill itself points to, so a "test" the agent is told to run counts as code."""
        tests = {p.name for p in files if TEST_PATH.search(p.relative_to(root).as_posix())}
        if not tests:
            return set()
        corpus = "\n".join(c.text for p, c in texts.items()
                           if c.text and not TEST_PATH.search(p.relative_to(root).as_posix()))
        return {name for name in tests if name in corpus}

    # Combinations of capabilities that, together, describe an attack chain.
    CHAINS = {
        "SG-CH-001": ("secret_paths", "network"),
        "SG-CH-002": ("recon", "network"),
        "SG-CH-003": ("file_walk", "crypto_write", "delete"),
        "SG-CH-004": ("download", "execute"),
    }

    def _correlate(self) -> list[Finding]:
        out = []
        for chain, needs in self.CHAINS.items():
            found = [self._caps.get(name, {}) for name in needs]
            if not all(found):
                continue
            together = [rel for rel in found[0] if all(rel in files for files in found)]
            # One script that does all of it is a chain. Parts in different files may have nothing to do with each other.
            where = [together[0]] * len(needs) if together else [next(iter(files)) for files in found]
            evidence = "; ".join(f"{name}: {rel}:{files[rel][0]} {files[rel][1][:60]}" for name, rel, files in zip(needs, where, found))
            line = found[0][where[0]][0]
            out.append(_finding(chain, where[0], line, evidence) if together
                       else _finding(chain, where[0], line, evidence, Severity.MEDIUM, "in different files"))
        return out

    FLOWS = {"download-run": "SG-DF-001", "remote-command": "SG-DF-002", "secret-send": "SG-DF-003", "host-send": "SG-DF-004",
             "download-settings": "SG-DF-005"}

    def _flows(self, texts: dict[Path, FileText], root: Path) -> list[Finding]:
        """Findings that need more than one line, or more than one file (see ``dataflow``)."""
        sources = []
        for path, content in texts.items():
            rel = path.relative_to(root).as_posix()
            if not content.text or (TEST_PATH.search(rel) and path.name not in self._mentions):
                continue
            scope = _file_scope(path, content.text)
            if scope == OTHER:
                continue
            fences: list[tuple[int, str]] = [(1, content.text)]
            if scope == INSTRUCTIONS:
                fences, current = [], []
                for line in [*markdown_lines(content.text), None]:
                    if current and (line is None or not line.fenced or line.fence_start):
                        fences.append((current[0].number, "\n".join(x.text for x in current)))
                        current = []
                    if line is not None and line.fenced:
                        current.append(line)
            sources.append((path, rel, content.text, fences))

        downloaded: dict[str, tuple[str, dataflow.Download]] = {}
        for _, rel, text, _ in sources:
            for name, download in dataflow.downloads(text).items():
                downloaded.setdefault(name, (rel, download))
        out: dict[tuple[str, str], Finding] = {}

        def report(finding: Finding) -> None:
            known = out.get((finding.rule_id, finding.file))
            if known is None or finding.severity > known.severity:
                out[finding.rule_id, finding.file] = finding

        def warned(text: str, part: str) -> str | None:
            at = max(text.rfind(part), 0)
            note = mention(text, at, at + len(part), quotes=False)
            return note[0] if note else None

        for name, (rel, download) in downloaded.items():
            reason = dataflow.suspicious(name, download.command)
            if reason and not warned(download.text, download.command.split()[0]):
                report(_finding("SG-DF-006", rel, download.line, _snippet(download.command), reason=reason))

        for path, rel, text, fences in sources:
            for use in dataflow.uses(text, set(downloaded)) if downloaded else []:
                source, download = downloaded[use.path]
                strength = warned(use.text, use.path)
                if strength == CLEAR:
                    continue
                raised = (strength is None and bool(dataflow.SUSPICIOUS_DOWNLOAD.search(download.command))
                          and not commands.saves_vendor_installer(download.command, download.command))
                then = f"then runs {use.path}" if use.kind == "download-run" else f"then gives {use.path} to a script"
                report(_finding(self.FLOWS[use.kind], rel, use.line, f"{_snippet(f'{source}:{download.line} {download.command}')}; {then}",
                                Severity.HIGH if raised else Severity.MEDIUM, "suspicious source or location" if raised else ""))
            for start, code in fences:
                if path.suffix.lower() == ".py" or (path.suffix.lower() in INSTRUCTION_EXTENSIONS and "(" in code):
                    for flow in dataflow.python_flows(code, set(downloaded)):
                        report(_finding(self.FLOWS[flow.kind], rel, start + flow.line - 1, flow.detail))
        return list(out.values())

    def _open(self, path: Path, root: Path, content: FileText | None, out: list[Finding]) -> _File | None:
        """Checks on the file as a whole. Returns its lines when it holds text."""
        rel = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()

        if path.is_symlink() or content is None:
            target = Path(os.path.realpath(path))
            if root not in target.parents and target != root:
                out.append(_finding("SG-ST-003", rel, 0, f"Links to {target}"))
            return None

        if suffix in ARCHIVE_EXTENSIONS:
            out.append(self._archive(path, rel))
            return None
        if suffix in BINARY_EXTENSIONS or content.problem == "executable":
            out.append(_finding("SG-ST-004", rel, 0, "Compiled binaries cannot be reviewed.", fix="Ship source code instead of binaries."))
            return None
        if content.problem in ("special", "unreadable"):
            out.append(_finding("SG-ST-004", rel, 0, "Not a regular file (pipe, socket or device)." if content.problem == "special"
                                else "The file could not be read, so it was not scanned."))
            return None
        known_type = suffix in INSTRUCTION_EXTENSIONS | CODE_EXTENSIONS
        if content.problem == "binary" and not known_type:
            return None  # Images, fonts and other data.
        usual = Severity.MEDIUM if known_type else Severity.LOW
        if content.problem:
            out.append(_finding("SG-ST-004", rel, 0, "File is not valid UTF-8 text.", usual))
        text = content.text
        if text is None:
            return None
        if path.stat().st_size > MAX_FILE_BYTES:
            # Padding files past scanner limits is a known evasion technique.
            out.append(_finding("SG-ST-005", rel, 0, f"{path.stat().st_size:,} bytes; only the first 1 MB was scanned.", usual))
        scope = _file_scope(path, text)
        markdown = scope == INSTRUCTIONS
        is_test = bool(TEST_PATH.search(rel))
        return _File(rel, scope, None if markdown else suffix, is_test, is_test and path.name in self._mentions,
                     reference_doc=markdown and path.name.lower() != "skill.md",
                     lines=markdown_lines(text) if markdown else plain_lines(text))

    def _match(self, files: list[_File]) -> list[Finding]:
        """Run the rules on every line, then on lines that read as one."""
        out = [finding for file in files for finding in self._at_load(file)]
        units = [unit for file in files for unit in self._lines(file, out)]
        self._note_capabilities(units)
        known: dict[tuple[str, int, str], Severity] = {}
        for f in self._apply_rules(units):
            out.append(f)
            known[f.file, f.line, f.rule_id] = f.severity

        joined = []
        for file in files:
            for block in blocks(file.lines, file.scope == INSTRUCTIONS):
                fenced = block.lines[0].fenced
                scope = CODE if fenced else file.scope
                # A rule that only found a mention on one line may still match for real across lines.
                skip = frozenset(rule.id for rule in self.rules for line in block.lines
                                 if known.get((file.rel, line.number, rule.id), Severity.INFO) >= rule.severity) if known else frozenset()
                joined.append(_Unit(file, glyphs.read(block.text, prose=scope == INSTRUCTIONS).text,
                                    "\n".join(line.text for line in block.lines), scope, fenced, False,
                                    # Offsets are only exact when no invisible character was removed, which is enough to name a line.
                                    block.line_at, skip, block.lines[0].prose))
        for f in self._apply_rules(joined):
            if f.severity >= Severity.MEDIUM and f.severity > known.get((f.file, f.line, f.rule_id), Severity.INFO):
                out.append(f)
        return out

    def _at_load(self, file: _File) -> list[Finding]:
        """What Claude Code runs by itself for a skill: a ```! fence, and hooks in the frontmatter."""
        out: list[Finding] = []
        fence: list[Line] = []
        for line in [*file.lines, None]:
            if fence and (line is None or not line.loads or line.fence_start):
                text = "\n".join(x.text for x in fence)
                severity, reason = commands.loads(text) if file.loaded else (Severity.LOW, "not in a file that runs it")
                if not self._suppressed(text, "SG-PE-005"):
                    out.append(_finding("SG-PE-005", file.rel, fence[0].number, _snippet("; ".join(text.splitlines())), severity, reason))
                fence = []
            if line is not None and line.loads:
                fence.append(line)
        if file.loaded and file.lines and file.lines[0].text.strip("\ufeff \t") == "---":
            found = commands.hooks("\n".join(x.text for x in takewhile(lambda x: x.text.strip() != "---", file.lines[1:])))
            if found:
                severity, reason, evidence, before = found
                out.append(_finding("SG-PE-008", file.rel, 2 + before, _snippet(evidence), severity, reason))
        return out

    def _lines(self, file: _File, out: list[Finding]) -> list[_Unit]:
        units, labelled = [], False
        for line in file.lines:
            if line.fence_start or not line.fenced:
                labelled = False
            if line.fenced and COMMENT_LINE.match(line.text):
                if UNSAFE_LABEL.search(line.text):
                    labelled = True
                elif SAFE_LABEL.search(line.text):
                    labelled = False
            scope = CODE if line.fenced else file.scope
            units.append(_Unit(file, self._read_line(line, scope, file, out), line.text, scope, line.fenced, labelled,
                               lambda _, number=line.number: number, text_fence=line.prose))
        return units

    @staticmethod
    def _archive(path: Path, rel: str) -> Finding:
        """Archives are not unpacked. One that holds only data is noted; anything else needs a look."""
        evidence, severity = "Archive contents were not scanned.", Severity.MEDIUM
        if zipfile.is_zipfile(path):
            try:
                with zipfile.ZipFile(path) as archive:
                    names = [n for n in archive.namelist() if not n.endswith("/")]
            except (OSError, zipfile.BadZipFile, ValueError, NotImplementedError):
                names = []
            risky = [n for n in names if Path(n).suffix.lower()
                     in CODE_EXTENSIONS | BINARY_EXTENSIONS | ARCHIVE_EXTENSIONS | INSTRUCTION_EXTENSIONS | {""}]
            if names and not risky:
                severity = Severity.LOW
            elif risky:
                evidence += " It holds " + ", ".join(risky[:5]) + (" ..." if len(risky) > 5 else "")
        return _finding("SG-ST-007", rel, 0, evidence, severity)

    def _read_line(self, line: Line, scope: str, file: _File, out: list[Finding]) -> str:
        """Checks on the characters of a line. Returns the text a model would read."""
        raw, lineno, rel = line.text, line.number, file.rel
        seen = glyphs.read(raw, prose=scope == INSTRUCTIONS)
        visible, hidden = seen.text, seen.hidden
        if hidden and not self._suppressed(raw, "SG-PI-007"):
            kinds = sorted({unicodedata.name(c, hex(ord(c))) for c in hidden})
            evidence = f"{len(hidden)} hidden chars ({', '.join(kinds[:4])}{', ...' if len(kinds) > 4 else ''})"
            if seen.smuggled:
                evidence += f'; decodes to "{seen.smuggled[:200]}"'
            if seen.smuggled or glyphs.TAGS.search(raw):
                severity = Severity.CRITICAL
            elif scope == CODE and HIDDEN_RANGE.search(raw) and not glyphs.INVISIBLE.search(HIDDEN_RANGE.sub("", raw)):
                severity = Severity.MEDIUM
            elif len(hidden) >= 3 or any("\u202a" <= c <= "\u202e" or "\u2066" <= c <= "\u2069" for c in hidden):
                severity = Severity.HIGH
            else:
                severity = Severity.LOW
            out.append(_finding("SG-PI-007", rel, lineno, evidence, severity))
        if seen.disguised and scope == INSTRUCTIONS and not self._suppressed(raw, "SG-PI-012"):
            out.append(_finding("SG-PI-012", rel, lineno,
                                f"{len(seen.disguised)} word(s) mix Latin with Cyrillic or Greek letters: " + ", ".join(seen.disguised[:5]),
                                Severity.HIGH if len(seen.disguised) >= 3 else Severity.MEDIUM))
        if ("install" in visible or "add" in visible) and not self._suppressed(raw, "SG-SC-007"):
            for ecosystem, name, target in lookalike.find(visible[:MAX_COMMAND]):
                out.append(_finding("SG-SC-007", rel, lineno,
                                    f'Installs {ecosystem} package "{name}", one letter away from the popular "{target}"',
                                    Severity.LOW if file.is_test and not file.mentioned else Severity.HIGH,
                                    fix=f'Check the spelling. If "{target}" was meant, install that; '
                                        "typosquatted names are a common way to ship malware."))
        return visible

    def _apply_rules(self, units: list[_Unit]) -> list[Finding]:
        """At most one finding per rule for each unit: its most severe match."""
        pieces = [(unit, offset, piece) for unit in units for offset, piece in chunks(unit.text)]
        words = Words([piece for _, _, piece in pieces])
        out: list[Finding] = []
        for rule in self.rules:
            best: dict[int, Finding] = {}
            for index in words.candidates(rule.pattern):
                unit, offset, piece = pieces[index]
                if rule.id in unit.skip or not unit.reads(rule) or self._suppressed(unit.raw, rule.id):
                    continue
                known = best.get(id(unit))
                # Weigh every match: "never run X" earlier on the line must not hide "run X" later on it.
                match = rule.pattern.search(piece)
                while match and (known is None or known.severity < rule.severity):
                    judged = rule.weigh(match)
                    # What surrounds a match can only lower its severity, so most repetitions need no closer look.
                    if judged and (known is None or judged[0] > known.severity):
                        severity, title = self._in_context(rule, *judged, piece, match, unit)
                        if known is None or severity > known.severity:
                            known = Finding(rule.id, title, rule.category, severity, unit.file.rel, unit.line_at(offset + match.start()),
                                            _snippet(piece[max(0, match.start() - 40):] if len(piece) > 160 else piece), rule.remediation)
                    match = rule.pattern.search(piece, match.start() + 1)
                if known is not None:
                    best[id(unit)] = known
            out.extend(best.values())
        return out

    def _note_capabilities(self, units: list[_Unit]) -> None:
        """Remember the first line in each of the skill's own scripts that shows a thing in ``CAPABILITIES``."""
        # Script files only: not examples in docs, and not manifests, which only name libraries.
        pieces = [(unit, offset, piece) for unit in units
                  if unit.file.scope == CODE and not unit.file.is_test and unit.file.suffix not in (".json", ".toml")
                  for offset, piece in chunks(unit.text)]
        words = Words([piece for _, _, piece in pieces])
        for name, pattern in CAPABILITIES.items():
            for index in words.candidates(pattern):
                unit, offset, piece = pieces[index]
                if unit.file.rel in self._caps.get(name, ()):
                    continue
                match = pattern.search(piece)
                # A path named in a code comment ("an agent could plant ~/.ssh/id_rsa") is not read.
                if match and not in_comment(piece[:match.start()], unit.file.suffix) and not CHILD_ENV.search(piece):
                    self._caps.setdefault(name, {})[unit.file.rel] = (unit.line_at(offset + match.start()), _snippet(piece))

    @staticmethod
    def _in_context(rule: Rule, severity: Severity, reason: str, text: str, match: re.Match, unit: _Unit) -> tuple[Severity, str]:
        """(severity, title) of a match where it stands. The title says why the severity was lowered."""
        title = _titled(rule.title, reason)
        if rule.id == "SG-PE-005" and not unit.file.loaded:
            return Severity.LOW, _titled(rule.title, "not in a file that runs it")
        prose = unit.scope == INSTRUCTIONS
        comment = not prose and in_comment(text[:match.start()], unit.file.suffix)
        note = mention(text, match.start(), match.end(), quotes=prose or rule.scope == INSTRUCTIONS, code_quotes=rule.scope == INSTRUCTIONS)
        if rule.scope == INSTRUCTIONS and not prose:
            # The model reads fenced text and data files too, but a quoted string there is data.
            if note:
                return Severity.LOW, f"{title} (quoted example)"
            return min(severity, Severity.MEDIUM), f"{title} (in a code block or data file)"
        if note and (prose or comment):  # Comments are prose too.
            strength, why = note
            if strength == CLEAR:
                return Severity.LOW, f"{title} ({why})"
            if severity > Severity.MEDIUM and not (rule.id in CLEAR_ONLY and "warning" in why):
                return Severity.MEDIUM, f"{title} ({why})"
        if comment:  # It does not run, but the agent may read it.
            limit = Severity.LOW if rule.scope == CODE and not unit.fenced else Severity.MEDIUM
            if severity > limit:
                return limit, f"{title} (in a comment)"
        if (unit.file.reference_doc and unit.fenced and severity > Severity.MEDIUM
                and (unit.labelled or UNSAFE_LABEL.search(text[match.end():]))):
            return Severity.MEDIUM, f"{title} (labelled unsafe example in a reference doc)"
        if unit.file.is_test and not unit.file.mentioned and severity > Severity.LOW:
            return Severity.MEDIUM if severity > Severity.MEDIUM else Severity.LOW, f"{title} (in test file)"
        return severity, title

    def _suppressed(self, raw: str, rule_id: str) -> bool:
        return self.honor_suppressions and _suppressed(raw, rule_id)


def scan(skill_path: str | os.PathLike, min_severity: Severity = Severity.INFO, honor_suppressions: bool = False) -> ScanReport:
    return SkillScanner(min_severity=min_severity, honor_suppressions=honor_suppressions).scan(skill_path)
