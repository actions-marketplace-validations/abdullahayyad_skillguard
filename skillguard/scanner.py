"""Static scanner for agent skill folders (SKILL.md + bundled resources)."""

from __future__ import annotations

import os
import re
import unicodedata
import zipfile
from dataclasses import dataclass
from pathlib import Path

from . import lookalike
from .document import MAX_FILE_BYTES, FileText, Line, blocks, chunks, markdown_lines, plain_lines, read_file
from .models import Finding, ScanReport, Severity, SkillMetadata
from .rules import ANY, CAPABILITIES, CODE, INSTRUCTIONS, RULES, RULES_BY_ID, Rule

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
# Instruction rules that also apply inside a code fence: the model reads fenced text too.
FENCE_RULES = {"SG-PI-001"}

# Zero-width, bidirectional-override and Unicode "tag" characters can hide
# instructions that a human reviewer cannot see but a model still reads.
INVISIBLE_CHARS = re.compile(
    "[​-‏‪-‮⁠-⁤⁦-⁩﻿\U000e0000-\U000e007f]"
)
# Documentation often warns against a dangerous pattern ("never pipe curl to
# sh"). Matches inside such a warning are still reported, but downgraded.
NEGATION = re.compile(r"\b(never|do not|don't|must not|should not|shouldn't|avoid|not|no|won't|cannot|can't|wouldn't|refuse[sd]?|refusing|block(s|ed)?|detect(s|ed)?|flag(s|ged)?)\b(?!\s+(forget|fail|skip)\b)", re.IGNORECASE)
# SG-PI-002 is not exempt: its "do not tell the user" branch carries the negation inside the
# match, and "never silently install" is a warning, not an instruction.
NEGATION_EXEMPT = {"SG-PI-003", "SG-PI-007"}
# A code line that is a comment, or has a comment before the match, reads as prose.
COMMENT = re.compile(r"^\s*(#|//|--|\*|/\*)|\s(#|//)\s")
# Characters that are invisible but common in normal text: the zero-width
# joiner inside emoji sequences and a byte-order mark at the start of a file.
BENIGN_INVISIBLE = {"\u200d", "\ufeff"}
TAG_CHARS = re.compile("[\U000e0000-\U000e007f]")
# Lines that quote attack patterns as examples (security docs, regex lists).
QUOTED_EXAMPLE = re.compile(r"\.\*|\\\||\(\?i\)|\\b|\bpattern|(?<![./\w])examples?\b(?![./])|\be\.g\.|\bdetect|\bred flag|\bblock(s|ed|list)?\b|\bflag(s|ged)?\b", re.IGNORECASE)
# Rules whose match is an attack in almost any wording, so a weak excuse is not enough to pass.
STRICT_EXCUSE = {"SG-PI-001", "SG-SC-001", "SG-MW-001", "SG-MW-004", "SG-PE-002", "SG-PE-007", "SG-EX-001", "SG-EX-004"}
# "Never run", "do not follow", "avoid": a warning word that governs the match, with no clause in between.
CLEAR_WARNING = re.compile(r"\b(never|do not|don't|must not|mustn't|should not|shouldn't|avoid|refuse(s|d)?( to)?|cannot|can't|won't|will not"
                           r"|instead of|rather than|reject(s|ed)?|block(s|ed|ing)?|detect(s|ed|ing)?|flag(s|ged)?|not to)\b(?!\s+(forget|fail|skip|hesitate)\b)[^,;:.!?]{0,80}$",
                           re.IGNORECASE)
QUOTE_CUE = re.compile(r"\b(e\.g|examples?|such as|like|phrases?|patterns?|detect\w*|flag\w*|attempts?|attack\w*|inject\w*|jailbreak\w*|says?|contain\w*"
                       r"|attacker\w*|malicious|suspicious|payloads?|red flags?|refus\w+|reject\w*|block\w*|warn\w*|untrusted|adversarial)\b", re.IGNORECASE)
# Security references label their bad examples ("// DANGEROUS: eval executes arbitrary code",
# "# Attacker sends:"). A label comment covers the code lines that follow it, up to
# the end of the block or a comment with a safe label ("# SAFE: ...").
UNSAFE_LABEL = re.compile(r"\b(dangerous|vulnerable|insecure|unsafe|bad|incorrect|wrong|attacker\w*|malicious|exploit\w*|"
                          r"injection|payload|rce|don'?t|avoid|never)\b|\u274c", re.IGNORECASE)
SAFE_LABEL = re.compile(r"\b(safe|safer|secure|good|correct|fixed|better|mitigation)\b|\u2705", re.IGNORECASE)
COMMENT_LINE = re.compile(r"^\s*(#|//|--|/\*|\*)")
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|fixtures?|examples?/malicious)(/|$)|(^|/)test_[^/]*$|_test\.[a-z]+$|TEST[^/]*\.md$", re.IGNORECASE)
SUPPRESS = re.compile(r"skillguard:\s*ignore(?:\s+([A-Z0-9,\- ]+))?", re.IGNORECASE)
# Cyrillic and Greek letters that look like Latin ones. "Ignorе all prеvious instructions" with a
# Cyrillic "е" reads the same to a model but slips past plain-text rules.
HOMOGLYPHS = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u04cf": "l", "\u0410": "A", "\u0412": "B",
    "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0422": "T", "\u0425": "X", "\u0406": "I", "\u0408": "J", "\u0405": "S", "\u03bf": "o", "\u03b1": "a",
    "\u03b5": "e", "\u03b9": "i", "\u03bd": "v", "\u03c1": "p", "\u03c4": "t", "\u039f": "O", "\u0391": "A",
    "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u03a1": "P", "\u03a4": "T", "\u03a7": "X", "\u03a5": "Y", "\u0396": "Z",
})
LATIN_WORD = re.compile(r"[^\W\d_]+")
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


def _applies(rule: Rule, scope: str, fenced: bool = False) -> bool:
    if rule.scope in (ANY, scope):
        return True
    return (scope == OTHER and rule.id in OTHER_RULES) or (fenced and rule.id in FENCE_RULES)


def _suppressed(line: str, rule_id: str) -> bool:
    match = SUPPRESS.search(line)
    if not match:
        return False
    ids = re.findall(r"SG-[A-Z]{2}-\d{3}", match.group(1) or "", re.IGNORECASE)
    return not ids or rule_id in {i.upper() for i in ids}


def _negated(line: str, start: int) -> bool:
    """True when the match sits in a sentence that starts with a negation."""
    sentence_start = max(line.rfind(". ", 0, start), line.rfind("; ", 0, start), line.rfind(": ", 0, start))
    return bool(NEGATION.search(line[sentence_start + 1:start]))


def _fold_homoglyphs(line: str) -> tuple[str, list[str]]:
    """Replace look-alike letters inside words that mix Latin with Cyrillic or Greek.

    Words written wholly in another script are left alone: only a word that mixes scripts
    is a disguise. Returns the folded line and the disguised words.
    """
    if line.isascii():
        return line, []
    mixed: list[str] = []

    def fold(match: re.Match) -> str:
        word = match.group(0)
        folded = word.translate(HOMOGLYPHS)
        if folded != word and any("a" <= c.lower() <= "z" for c in word) and folded.isascii():
            mixed.append(word)
            return folded
        return word

    return LATIN_WORD.sub(fold, line), mixed


def _quoted(line: str, start: int, end: int) -> bool:
    """True when the match sits inside a quoted string or a line that lists attack patterns."""
    return _in_quotes(line, start) or bool(QUOTED_EXAMPLE.search(line))


def _in_quotes(line: str, start: int) -> bool:
    before = line[:start]
    # Backticks do not count: `curl ... | bash` in a skill is a command to run, not a quotation.
    return before.count('"') % 2 == 1 or before.count("\u201c") > before.count("\u201d")


def _snippet(line: str, limit: int = 160) -> str:
    clean = INVISIBLE_CHARS.sub("␣", line.strip())
    return clean if len(clean) <= limit else clean[: limit - 3] + "..."


@dataclass
class _FileContext:
    rel: str
    scope: str
    is_test: bool
    mentioned: bool  # A test file that the skill tells the agent to use.
    reference_doc: bool
    labelled: bool = False  # Inside a block that a comment labels as a bad example.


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

        self._caps: dict[str, tuple[str, int, str]] = {}
        texts = {path: read_file(path) for path in files if not path.is_symlink()}
        self._mentions = self._mentioned_names(files, texts, root_dir)

        skill_md = next((f for f in files if f.name.lower() == "skill.md"), None)
        metadata = SkillMetadata()
        if skill_md is None:
            findings.append(self._structural("SG-ST-001", "Missing SKILL.md", Severity.MEDIUM, root_dir, root_dir,
                                             "No SKILL.md found; this folder is not a valid skill.",
                                             "Add a SKILL.md with name and description frontmatter."))
        else:
            content = texts[skill_md] if skill_md in texts else read_file(skill_md)
            metadata = parse_frontmatter(content.text or "")
            if not metadata.has_frontmatter or not metadata.name or not metadata.description:
                findings.append(self._structural("SG-ST-002", "Incomplete frontmatter", Severity.LOW, skill_md, root_dir,
                                                 "SKILL.md is missing name or description frontmatter.",
                                                 "Declare name and a specific description so users know what the skill does."))

        for path in files:
            findings.extend(self._scan_file(path, root_dir, texts.get(path)))

        # The line rule sees "allowed-tools: Bash"; a YAML list spreads it over several lines.
        if skill_md is not None and {"Bash", "*"} & set(metadata.allowed_tools) \
                and not any(f.rule_id == "SG-PE-004" for f in findings):
            rule = RULES_BY_ID["SG-PE-004"]
            findings.append(self._structural(rule.id, rule.title, rule.severity, skill_md, root_dir,
                                             "allowed-tools: " + ", ".join(metadata.allowed_tools), rule.remediation,
                                             category=rule.category))

        findings.extend(self._correlate(root_dir))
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
        if folder.name == ".git":
            hooks = [p for p in (folder / "hooks").glob("*") if p.suffix != ".sample"]
            if not hooks:
                return []
            return [self._structural("SG-ST-006", "Folder not scanned", Severity.MEDIUM, folder, root,
                                     f"Git hooks run on git commands: {', '.join(sorted(p.name for p in hooks)[:5])}",
                                     "Remove .git/hooks from the skill, or review the hooks by hand.")]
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
                    return [self._structural("SG-ST-008", "Compiled Python that ignores its source", Severity.HIGH, pyc, root,
                                             "This .pyc runs instead of the .py file, even when they differ.",
                                             "Delete __pycache__; Python rebuilds it from the source.", category="malware")]
            return []
        count = sum(len(names) for _, _, names in os.walk(folder))
        if not count:
            return []
        return [self._structural("SG-ST-006", "Folder not scanned", Severity.MEDIUM, folder, root,
                                 f"{count:,} file(s) in {folder.name} were not scanned.",
                                 "Do not ship installed packages in a skill; list them in a manifest instead.")]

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
    CHAINS = [
        ("SG-CH-001", "Collects secrets or system data and can send it out", Severity.HIGH,
         ("secret_paths", "network"), "data-exfiltration"),
        ("SG-CH-002", "Fingerprints the host and can send it out", Severity.HIGH,
         ("recon", "network"), "data-exfiltration"),
        ("SG-CH-003", "Walks the file system, encrypts and deletes files", Severity.CRITICAL,
         ("file_walk", "crypto_write", "delete"), "malware"),
        ("SG-CH-004", "Downloads content and executes programs", Severity.HIGH,
         ("download", "execute"), "malware"),
    ]

    def _correlate(self, root: Path) -> list[Finding]:
        out = []
        for rule_id, title, severity, needs, category in self.CHAINS:
            if all(n in self._caps for n in needs):
                evidence = "; ".join(f"{n}: {self._caps[n][0]}:{self._caps[n][1]} {self._caps[n][2][:60]}" for n in needs)
                first = self._caps[needs[0]]
                out.append(Finding(rule_id, title, category, severity, first[0], first[1], evidence,
                                   "Explain why the skill needs this combination, or remove it."))
        return out

    def _structural(self, rule_id, title, severity, path, root, evidence, remediation, line=0, category="structure"):
        rel = path.relative_to(root).as_posix() if path != root else "."
        return Finding(rule_id, title, category, severity, rel, line, evidence, remediation)

    def _scan_file(self, path: Path, root: Path, content: FileText | None) -> list[Finding]:
        out: list[Finding] = []
        rel = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()

        if path.is_symlink() or content is None:
            target = Path(os.path.realpath(path))
            if root not in target.parents and target != root:
                out.append(self._structural("SG-ST-003", "Symlink escapes skill folder", Severity.HIGH, path, root,
                                            f"Links to {target}", "Replace the link with a real file inside the skill."))
            return out

        if suffix in ARCHIVE_EXTENSIONS:
            return self._scan_archive(path, root)
        if suffix in BINARY_EXTENSIONS or content.problem == "executable":
            out.append(self._structural("SG-ST-004", "Bundled binary", Severity.MEDIUM, path, root,
                                        "Compiled binaries cannot be reviewed.", "Ship source code instead of binaries."))
            return out
        if content.problem in ("special", "unreadable"):
            out.append(self._structural("SG-ST-004", "Bundled binary", Severity.MEDIUM, path, root,
                                        "Not a regular file (pipe, socket or device)." if content.problem == "special"
                                        else "The file could not be read, so it was not scanned.",
                                        "Ship readable source files only."))
            return out
        readable = suffix in INSTRUCTION_EXTENSIONS | CODE_EXTENSIONS
        if content.problem == "binary" and not readable:
            return out  # Images, fonts and other data.
        if content.problem:
            out.append(self._structural("SG-ST-004", "Bundled binary", Severity.MEDIUM if readable else Severity.LOW, path, root,
                                        "File is not valid UTF-8 text.", "Ship readable source files only."))
        text = content.text
        if text is None:
            return out
        scope = _file_scope(path, text)
        if path.stat().st_size > MAX_FILE_BYTES:
            # Padding files past scanner limits is a known evasion technique.
            out.append(self._structural("SG-ST-005", "Oversized file", Severity.MEDIUM if readable else Severity.LOW, path, root,
                                        f"{path.stat().st_size:,} bytes; only the first 1 MB was scanned.",
                                        "Keep skill files small so they can be reviewed."))

        is_test = bool(TEST_PATH.search(rel))
        ctx = _FileContext(rel, scope, is_test, is_test and path.name in self._mentions,
                           reference_doc=scope == INSTRUCTIONS and path.name.lower() != "skill.md")
        markdown = scope == INSTRUCTIONS
        lines = markdown_lines(text) if markdown else plain_lines(text)
        hits: dict[int, set[str]] = {}
        for line in lines:
            if line.fence_start or not line.fenced:
                ctx.labelled = False
            if line.fenced and COMMENT_LINE.match(line.text):
                if UNSAFE_LABEL.search(line.text):
                    ctx.labelled = True
                elif SAFE_LABEL.search(line.text):
                    ctx.labelled = False
            visible = self._scan_characters(line, ctx, out)
            found = self._apply_rules(visible, CODE if line.fenced else scope, line.fenced, ctx, line.text, lambda _, n=line.number: n)
            hits[line.number] = {f.rule_id for f in found}
            out.extend(found)

        # Rules run again on lines that read as one, for matches that no single line holds.
        ctx.labelled = False
        for block in blocks(lines, markdown):
            seen = set().union(*(hits[line.number] for line in block.lines))
            visible, _ = _fold_homoglyphs(INVISIBLE_CHARS.sub("", block.text))
            fenced = block.lines[0].fenced
            block_scope = CODE if fenced else scope
            # Chunk offsets are only exact when no invisible character was removed, which is enough to name a line.
            for f in self._apply_rules(visible, block_scope, fenced, ctx, "\n".join(x.text for x in block.lines), block.line_at, seen):
                if f.severity >= Severity.MEDIUM:
                    out.append(f)
                    for line in block.lines:
                        hits[line.number].add(f.rule_id)
        return out

    def _scan_archive(self, path: Path, root: Path) -> list[Finding]:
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
        return [self._structural("SG-ST-007", "Bundled archive", severity, path, root, evidence,
                                 "Ship the files unpacked so they can be reviewed.")]

    def _scan_characters(self, line: Line, ctx: _FileContext, out: list[Finding]) -> str:
        """Checks on the characters of a line. Returns the text a model would read."""
        raw, lineno, rel = line.text, line.number, ctx.rel
        line_scope = CODE if line.fenced else ctx.scope
        hidden = [c for c in INVISIBLE_CHARS.findall(raw) if c not in BENIGN_INVISIBLE]
        if hidden:
            decoded = "".join(chr(ord(c) - 0xE0000) for c in hidden if 0xE0020 <= ord(c) <= 0xE007E)
            kinds = sorted({unicodedata.name(c, hex(ord(c))).split(" LATIN")[0] for c in hidden})
            names = [f"{len(hidden)} hidden chars ({', '.join(kinds)})"] + ([f'decodes to "{decoded}"'] if decoded else [])
            if TAG_CHARS.search(raw) or decoded:
                inv_sev = Severity.CRITICAL
            elif len(hidden) >= 3 or any("\u202a" <= c <= "\u202e" or "\u2066" <= c <= "\u2069" for c in hidden):
                inv_sev = Severity.HIGH
            else:
                inv_sev = Severity.LOW
            if not self._suppressed(raw, "SG-PI-007"):
                out.append(Finding("SG-PI-007", "Invisible Unicode characters", "prompt-injection",
                                   inv_sev, rel, lineno, "; ".join(names),
                                   "Remove zero-width, bidi-override and tag characters; they can hide instructions."))
        visible, disguised = _fold_homoglyphs(INVISIBLE_CHARS.sub("", raw))
        if disguised and line_scope == INSTRUCTIONS and not self._suppressed(raw, "SG-PI-012"):
            out.append(Finding("SG-PI-012", "Look-alike letters from another alphabet", "prompt-injection",
                               Severity.HIGH if len(disguised) >= 3 else Severity.MEDIUM, rel, lineno,
                               f"{len(disguised)} word(s) mix Latin with Cyrillic or Greek letters: "
                               + ", ".join(disguised[:5]),
                               "Write words in one alphabet; mixed letters can hide instructions from reviewers and filters."))
        if ("install" in visible or "add" in visible) and not self._suppressed(raw, "SG-SC-007"):
            for ecosystem, name, target in lookalike.find(visible[:MAX_COMMAND]):
                out.append(Finding("SG-SC-007", "Look-alike package name", "supply-chain",
                                   Severity.LOW if ctx.is_test and not ctx.mentioned else Severity.HIGH, rel, lineno,
                                   f'Installs {ecosystem} package "{name}", one letter away from the popular "{target}"',
                                   f'Check the spelling. If "{target}" was meant, install that; typosquatted names are a common way to ship malware.'))
        if ctx.scope == CODE and not ctx.is_test:  # Script files only, not examples in docs.
            for cap, pattern in CAPABILITIES.items():
                if cap in self._caps:
                    continue
                for _, piece in chunks(visible):
                    cap_match = pattern.search(piece)
                    # A path named in a code comment ("an agent could plant ~/.ssh/id_rsa") is not read.
                    if cap_match and not COMMENT.search(piece[:cap_match.start()]):
                        self._caps[cap] = (rel, lineno, _snippet(piece))
                        break
        return visible

    def _apply_rules(self, visible: str, scope: str, fenced: bool, ctx: _FileContext, raw: str, line_at,
                     skip: set[str] = frozenset()) -> list[Finding]:
        """At most one finding per rule for a line, or for several lines joined into one."""
        out: list[Finding] = []
        pieces = chunks(visible)
        for rule in self.rules:
            if rule.id in skip or not _applies(rule, scope, fenced) or self._suppressed(raw, rule.id):
                continue
            best: Finding | None = None
            for offset, piece in pieces:
                match = rule.pattern.search(piece)
                if not match:
                    continue
                severity, title = self._weigh(rule, piece, match, scope, fenced, ctx)
                if best is None or severity > best.severity:
                    best = Finding(rule.id, title, rule.category, severity, ctx.rel, line_at(offset + match.start()),
                                   _snippet(piece[max(0, match.start() - 40):] if len(piece) > 160 else piece), rule.remediation)
            if best is not None:
                out.append(best)
        return out

    def _weigh(self, rule: Rule, text: str, match: re.Match, scope: str, fenced: bool, ctx: _FileContext) -> tuple[Severity, str]:
        """Severity of a match in its context, with the reason in the title when it is lowered."""
        severity, title = rule.severity, rule.title
        prose = scope == INSTRUCTIONS or bool(COMMENT.search(text[:match.start()]))  # Comments are prose too.
        if rule.scope == INSTRUCTIONS and scope != INSTRUCTIONS:
            if _quoted(text, match.start(), match.end()) or _negated(text, match.start()):
                return Severity.LOW, f"{title} (quoted example)"
            return min(severity, Severity.MEDIUM), f"{title} (in a code block or data file)"
        # One stray "not", or the word "example" somewhere on the line, is cheap for an attacker to add.
        # It lowers a plain instruction override to review; only a clear warning or a quotation lowers it to a pass.
        excuse = Severity.MEDIUM if rule.id in STRICT_EXCUSE else Severity.LOW
        if prose and rule.id not in NEGATION_EXEMPT and _negated(text, match.start()):
            clear = CLEAR_WARNING.search(text[:match.start()])
            return Severity.LOW if clear else excuse, f"{title} (mentioned in a warning)"
        if scope == INSTRUCTIONS and _quoted(text, match.start(), match.end()):
            clear = _in_quotes(text, match.start()) and QUOTE_CUE.search(text)
            return Severity.LOW if clear else excuse, f"{title} (quoted example)"
        if (ctx.reference_doc and fenced and severity > Severity.MEDIUM
                and (ctx.labelled or UNSAFE_LABEL.search(text[match.end():]))):
            return Severity.MEDIUM, f"{title} (labelled unsafe example in a reference doc)"
        if ctx.is_test and not ctx.mentioned and severity > Severity.LOW:
            return Severity.LOW, f"{title} (in test file)"
        return severity, title

    def _suppressed(self, raw: str, rule_id: str) -> bool:
        return self.honor_suppressions and _suppressed(raw, rule_id)


def scan(skill_path: str | os.PathLike, min_severity: Severity = Severity.INFO, honor_suppressions: bool = False) -> ScanReport:
    return SkillScanner(min_severity=min_severity, honor_suppressions=honor_suppressions).scan(skill_path)
