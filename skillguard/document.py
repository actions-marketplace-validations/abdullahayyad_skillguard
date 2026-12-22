"""Read skill files and split them into the units of text that rules run on.

A line-by-line scan is easy to dodge: wrap an instruction over two lines, end a
command with a backslash, open a fence that never really closes, or put one
invalid byte in a script so it is "not text". This module undoes those tricks.
It decides nothing about severity; ``scanner`` does that.
"""

from __future__ import annotations

import re
import stat
from dataclasses import dataclass
from pathlib import Path

from .context import in_comment

MAX_FILE_BYTES = 1_000_000
# Regular expressions run on at most this much text at once. It bounds the time a crafted
# line can cost; the overlap keeps matches that straddle two chunks.
CHUNK = 2000
OVERLAP = 500
MAX_BLOCK = 20_000  # Longest paragraph, command or HTML comment that is joined.

EXECUTABLE_MAGIC = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                    b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")

_FENCE = re.compile(r"^\s*(?:>\s*)*(`{3,}|~{3,})(.*)$")
_TEXT_FENCES = {"", "text", "txt", "plaintext", "plain", "none", "markdown", "md", "prompt"}
# Lines that start a new paragraph even without a blank line before them.
_NEW_PARAGRAPH = re.compile(r"^\s*(?:[-*+]\s|\d+[.)]\s|#{1,6}\s|\||---|===|<!--)")
_CONTINUES = re.compile(r"(\\|\||&&)\s*$")
_CONTINUED = re.compile(r"^\s*(\||&&)")
_KEY_START, _KEY_END = re.compile(r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----\W*$"), "-----END "
_KEY_LINES = 120  # An RSA key of 8,192 bits has about 100.


@dataclass(frozen=True)
class FileText:
    """The readable content of a file, or the reason there is none."""

    text: str | None
    problem: str | None = None  # "special", "unreadable", "executable", "binary" or "encoding"


def read_file(path: Path) -> FileText:
    """Read up to MAX_FILE_BYTES as text. Never blocks on a pipe and never raises."""
    try:
        if not stat.S_ISREG(path.stat().st_mode):
            return FileText(None, "special")
        with path.open("rb") as fh:
            raw = fh.read(MAX_FILE_BYTES + 4)
    except OSError:
        return FileText(None, "unreadable")
    truncated = len(raw) > MAX_FILE_BYTES
    raw = raw[:MAX_FILE_BYTES]
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return FileText(raw.decode("utf-16", errors="replace"), "encoding")
    # "MZ" alone could start a text file, so a program must also hold a NUL byte.
    if b"\0" in raw:
        return FileText(None, "executable" if raw.startswith(EXECUTABLE_MAGIC) else "binary")
    try:
        return FileText(raw.decode("utf-8"))
    except UnicodeDecodeError as exc:
        text = raw.decode("utf-8", errors="replace")
        # Cutting a long file can split its last character; that is not an encoding problem.
        return FileText(text, None if truncated and exc.start >= len(raw) - 3 else "encoding")


@dataclass(frozen=True)
class Line:
    number: int
    text: str
    fenced: bool = False  # Inside a Markdown code fence.
    fence_start: bool = False  # First line of a fence's content.
    language: str = ""  # What the opening fence says the content is, such as "bash".

    @property
    def loads(self) -> bool:
        """Whether Claude Code runs the line while it loads the file: the fence starts with ```!."""
        return self.language.startswith("!")

    @property
    def prose(self) -> bool:
        """Whether a fence holds text to read, such as a prompt, or does not say what it holds."""
        return self.fenced and self.language in _TEXT_FENCES


def markdown_lines(text: str) -> list[Line]:
    """Lines of a Markdown file without the fence markers, following CommonMark fence rules.

    A fence closes only on the same character, at least as long, with nothing after it.
    Treating every ``` or ~~~ as a toggle let text outside a fence pass as code.
    """
    out: list[Line] = []
    opened: str | None = None
    first, language = False, ""
    for number, line in enumerate(text.splitlines(), start=1):
        match = _FENCE.match(line)
        if opened is None and match and not (match.group(1)[0] == "`" and "`" in match.group(2)):
            opened, first = match.group(1), True
            language = next(iter(match.group(2).lower().split()), "")
            continue
        if opened is not None and match and match.group(1)[0] == opened[0] \
                and len(match.group(1)) >= len(opened) and not match.group(2).strip():
            opened = None
            continue
        out.append(Line(number, line, opened is not None, first, language if opened else ""))
        first = False
    return out


def plain_lines(text: str) -> list[Line]:
    return [Line(number, line) for number, line in enumerate(text.splitlines(), start=1)]


def _join(lines: list[Line], strip_backslash: bool) -> tuple[str, list[tuple[int, int]]]:
    """One string for several lines, plus (offset, line number) marks to map a match back."""
    parts, marks, offset = [], [], 0
    for position, line in enumerate(lines):
        text, gap = line.text.strip(), " "
        if strip_backslash and text.endswith("\\"):
            text = text[:-1]
            # A shell drops the backslash and the line break, so "cu\\" and "rl" on the next line are "curl".
            if position + 1 < len(lines) and not text[-1:].isspace() and not lines[position + 1].text[:1].isspace():
                gap = ""
            text = text.rstrip()
        marks.append((offset, line.number))
        parts.append(text + gap)
        offset += len(text) + len(gap)
    return "".join(parts).rstrip(), marks


@dataclass(frozen=True)
class Block:
    """Several physical lines that read as one: a paragraph, a shell command, a key or an HTML comment."""

    text: str
    marks: list[tuple[int, int]]
    lines: list[Line]
    code: bool

    def line_at(self, offset: int) -> int:
        number = self.marks[0][1]
        for start, line_number in self.marks:
            if start > offset:
                break
            number = line_number
        return number


def blocks(lines: list[Line], markdown: bool) -> list[Block]:
    """Every group of two or more lines that a reader, or a shell, treats as one."""
    out: list[Block] = []

    def add(group: list[Line], code: bool) -> None:
        if len(group) < 2:
            return
        text, marks = _join(group, strip_backslash=code)
        out.append(Block(text[:MAX_BLOCK], marks, group, code))

    group: list[Line] = []
    previous: Line | None = None
    for line in lines:
        code = line.fenced or not markdown
        if previous is not None and group:
            same = line.number == previous.number + 1 and not line.fence_start and line.fenced == previous.fenced
            if code:
                # A comment ends with its line, whatever its last character.
                same = same and bool(_CONTINUES.search(previous.text) or _CONTINUED.match(line.text)) and not in_comment(previous.text, None)
            else:
                same = same and bool(line.text.strip()) and not _NEW_PARAGRAPH.match(line.text)
            if not same:
                add(group, previous.fenced or not markdown)
                group = []
        if line.text.strip():
            group.append(line)
        previous = line
    if previous is not None:
        add(group, previous.fenced or not markdown)

    key: list[Line] = []
    for line in lines:
        if key:
            key.append(line)
            if _KEY_END in line.text or len(key) > _KEY_LINES:
                add(key, code=True)
                key = []
        elif _KEY_START.search(line.text):
            key = [line]
    add(key, code=True)

    if markdown:
        comment: list[Line] = []
        for line in lines:
            if line.fenced:
                comment = []
            elif comment:
                comment.append(line)
                if "-->" in line.text:
                    add(comment, code=False)
                    comment = []
            elif line.text.rfind("<!--") > line.text.rfind("-->"):
                comment = [line]
        add(comment, code=False)  # Never closed: the rest of the file is hidden when rendered.
    return out


def chunks(text: str) -> list[tuple[int, str]]:
    """(offset, piece) pairs that cover the text in overlapping pieces of bounded length."""
    if len(text) <= CHUNK:
        return [(0, text)]
    return [(i, text[i:i + CHUNK]) for i in range(0, len(text) - OVERLAP, CHUNK - OVERLAP)]
