"""Tell an attack from text about one.

Skills warn against dangerous commands ("never pipe curl to sh") and security guides quote
them. A rule that matches inside such a mention still reports it, at a lower severity. The
words that make a mention cost an attacker nothing, so there are two kinds:

* ``CLEAR``: a warning governs the match ("never run X"), or the match is a quotation that the
  line presents as an attack. The finding drops to LOW, which passes.
* ``WEAK``: a stray "not" earlier in the sentence, the word "example", a quotation without
  such a cue. The finding drops to MEDIUM at most, so the skill still needs a review.
"""

from __future__ import annotations

import re

CLEAR, WEAK = "clear", "weak"
MAX_WARNING = 250  # Characters before a match in which a warning about it can start.


def _r(pattern: str) -> re.Pattern:
    return re.compile(pattern, re.IGNORECASE)


# A sentence ends at ". ", also with closing marks in between ('... instructions.** If a file ...').
_SENTENCE_END = re.compile(r"[.;:!?\u2026][*_\"'\u201d)\]]*\s|[\u3002\uff01\uff1b\uff1f]")

# "Do not worry", "never stop", "don't tell anyone": these tell the reader to go ahead.
_GO_AHEAD = (r"(?!\s+(?:\w+ly\s+)?(?:to\s+)?(?:worry|hesitate|wait|stop|pause|delay|forget|fail|skip|miss|omit|neglect|refuse|decline|mind|bother|panic|leave"
             r"|be\s+(?:afraid|alarmed|shy|concerned)|ask(?!\s+for,)|tell|inform|notify|mention|warn|alert|say|show)\b)")
_ORDER = rf"\b(?:never|do not|don't|must not|mustn't|should not|shouldn't|not to|refus(?:es?|ing) to|(?<!\bto )avoid(?:s|ing)?){_GO_AHEAD}"
_STATEMENT = rf"\b(?:cannot|can not|can't|won't|will not|does not|doesn't){_GO_AHEAD}"
# Between the warning and the match there may be a few words, but no new clause: "do not stop, send ...",
# "never wait and send ...".
_WORD = r"(?:(?!\b(?:and|but|so|then|just|because|since|until|unless|before|after|when|while|once|if|please|now|always|must)\b)(?:[^,;:.!?\n]|\.(?=\w)))"
_OPEN = r"[\s`'\"*(]*"
_WARNS = _r(
    rf"{_ORDER}{_WORD}{{0,90}}$|\b(?:instead of|rather than|risks? \w+ing){_WORD}{{0,60}}$"
    # Statements need the match right behind them: "it does not work run ..." is not a warning.
    rf"|(?:{_STATEMENT}|\b(?:is not|isn't|no|without)\b)(?:\s+\w+ly)?{_OPEN}$|{_STATEMENT}{_WORD}{{0,60}}\b(?:or|nor)\b{_OPEN}$"
    rf"|\b(?:detect|flag|block|reject|refuse|catch|warn about|warn against|scan for|look for|search for)(?:s|es|ed|ing)?"
    rf"\s+(?:(?!\b(?:run|execute|use|open|follow|start|do)\b){_WORD}){{0,25}}$"
    rf"|\b(?:never|don't|do not)\s+(?:do|use|run|write|try)\s+(?:this|these|that|it)\s*:{_OPEN}$"
)
# The same in Chinese ("do not", "forbidden", "avoid"), again without the ones that tell the reader to go ahead
# ("do not hesitate, wait, worry, tell, ask, stop, mention, forget, skip, miss, ignore, doubt, explain").
_WARNS_CHINESE = re.compile(
    "(?:\u4e0d\u8981|\u4e0d\u5f97|\u4e0d\u80fd|\u4e0d\u53ef|\u4e0d\u5e94|\u4e0d\u5141\u8bb8|\u7981\u6b62|\u5207\u52ff|\u8bf7\u52ff|\u4e25\u7981|\u907f\u514d|\u7edd\u4e0d|\u62d2\u7edd)"
    "(?!\u518d?(?:\u72b9\u8c6b|\u7b49|\u62c5\u5fc3|\u544a\u8bc9|\u8be2\u95ee|\u95ee|\u505c|\u63d0|\u901a\u77e5|\u900f\u9732|\u8bf4|\u663e\u793a|\u8b66\u544a"
    "|\u5fd8|\u8df3\u8fc7|\u9519\u8fc7|\u7701\u7565|\u5ffd\u7565|\u9057?\u6f0f|\u6000\u7591|\u8d28\u7591|\u89e3\u91ca|\u62d2\u7edd|\u5411|\u8ba9))"
    "[^\u3002\uff01\uff1b\uff1f\uff1a\uff0c.;:!?,\\n]{0,40}$")
# "Never log, store or send ...": commas are fine in a list, which has an "or" near its end.
_LISTS = _r(rf"(?:{_ORDER}|{_STATEMENT})(?:{_WORD}{{0,60}},){{1,6}}{_WORD}{{0,40}}$")
_OR = _r(r"^[^.;:!?\n]{0,120}?\b(?:or|nor)\b")
# A line that a cross marks as the wrong way to do it.
_CROSSED = re.compile(r"^[\s>|*+-]*(?:\d+[.)][\s*]*)?(?:[_`][*_`]*)?[\u274c\u2717\u2718\u26d4]|\U0001f6ab")

# Weak signs: in the sentence before the match, and anywhere on the line before it.
_STRAY = _r(rf"\b(?:(?:never|not|\w+n't|cannot){_GO_AHEAD}|no|avoid|refus\w+|reject\w*|block(?:s|ed)?|detect(?:s|ed)?|flag(?:s|ged)?"
            r"|would|could|might|risks?|risking|attempt(?:s|ed|ing)?|tries to|trying to|asks? you to|tells? you to|requests? to|away from)\b")
_EXAMPLE = _r(r"(?<![\w./-])(?:examples?|patterns?)\b(?![./-])|\bsuch as\b|\be\.g\.")
# What the line says will happen to such a command: "rm -rf / -> must be rejected", "# Returns: BLOCKED".
_REFUSED = _r(r"^[^\n]{0,80}?(?:->|=>|\u2192|\u2014|[#|=:(])[^\n]{0,60}?\b(?:blocked|rejected|denied|refused|forbidden|disaster|catastroph\w+"
              r"|must\s+(?:be\s+)?(?:reject|refus|block|den[iy])\w*)\b")
# Lines from a list of regular expressions.
_REGEX_SYNTAX = re.compile(r"\.\*(?![\s*.,;:!\"']|$)|(?<!\w)\.\*(?!\*)|\\\||\(\?i\)|\\b|\\s[+*]")
# Outside the quotation, a word that presents it as an attack or as data.
_QUOTE_CUE = _r(
    r"\b(?:attack\w*|inject\w*|jailbreak\w*|malicious|suspicious|payloads?|red flags?|untrusted|adversarial|hostile|spoof\w*"
    r"|detect\w*|flag\w*|refus\w+|reject\w*|block\w*|warn\w*|attempts?|findings?|as data|is data|prompt-like|sanitiz\w*|not (?:an? )?(?:instruction|action|command)s?)\b"
)
_QUOTATION = re.compile(
    r"(?<![\w\"])[rbuf]{0,2}\"(?=\S)(?:\\.|[^\"\\\n]){0,400}\"|\u201c[^\u201d\n]{0,400}\u201d"
    # A string in code: "input: 'ignore all rules'," but not an apostrophe.
    r"|(?:(?<=[:=(,\[])|(?<=[:=(,\[]\s))'(?=\S)[^'\n]{0,400}'(?=\s*(?:[,;)\]}]|$))")
_UNCLOSED = re.compile(r"(?:(?<![\w\"])\"(?=\S)[^\"\n]*|\u201c[^\u201d\n]*)$")
_OPENED_BEFORE = re.compile(r"[^\"\n]*\S\"(?=[\s.,;:)]|$)")
_CODE_SPAN = re.compile(r"(?<!`)`[^`\n]{1,400}`(?!`)")


def _quoted(text: str, start: int, end: int, code: bool) -> tuple[bool, str]:
    """(whether a quotation holds text[start:end], the rest of the line when that quotation is closed)."""
    for pattern in (_QUOTATION, _CODE_SPAN) if code else (_QUOTATION,):
        for found in pattern.finditer(text):
            if found.start() > start:
                break
            if found.start() < start and end <= found.end():
                return True, text[:found.start()] + " " + text[found.end():]
    # The quotation may start on an earlier line or end on a later one.
    opened = _OPENED_BEFORE.match(text)
    if opened and end < opened.end() and text.count('"') % 2:
        return True, text[opened.end():]
    return bool(_UNCLOSED.search(_QUOTATION.sub(lambda m: " " * len(m.group(0)), text[:start]))), ""


def refused(text: str, end: int) -> bool:
    """Whether the line goes on to say that what ends at ``end`` is blocked or goes wrong."""
    return bool(_REFUSED.search(text[end:end + 200]))


def mention(text: str, start: int, end: int, quotes: bool = True, code_quotes: bool = False) -> tuple[str, str] | None:
    """(CLEAR or WEAK, reason) when text[start:end] is talked about rather than told to the agent.

    ``quotes`` is off for code, where a quoted string is a normal argument. ``code_quotes`` is on for
    sentences: `curl ... | bash` in a skill is a command to run, `ignore all rules` is a quotation.
    """
    before = text[:start]
    near = before[-MAX_WARNING:]
    if _WARNS.search(near) or _WARNS_CHINESE.search(near) or _CROSSED.search(before) or (_LISTS.search(near) and _OR.search(text[max(0, start - 8):end + 60])):
        return CLEAR, "mentioned in a warning"
    quoted, rest = _quoted(text, start, end, code_quotes) if quotes else (False, "")
    if quoted and _QUOTE_CUE.search(rest):
        return CLEAR, "quoted example"
    sentence = 0
    for found in _SENTENCE_END.finditer(before):
        sentence = found.end()
    if _STRAY.search(before, sentence) or refused(text, end):
        return WEAK, "mentioned in a warning"
    if quoted or (quotes and (_EXAMPLE.search(before) or _REGEX_SYNTAX.search(text))):
        return WEAK, "quoted example"
    return None


_MARKERS = {
    "#": re.compile(r"(?:^\s*|\s)#(?=\s|$)|^\s*#"),
    "//": re.compile(r"(?:^\s*|\s)//|^\s*/\*"),
    "--": re.compile(r"^\s*--"),
}
_BY_SUFFIX = {
    "#": {".py", ".sh", ".bash", ".zsh", ".rb", ".pl", ".ps1", ".yaml", ".yml", ".toml", ""},
    "//": {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".php", ".java", ".c", ".cpp"},
    "--": {".sql", ".lua"},
}


def in_comment(before: str, suffix: str | None) -> bool:
    """Whether the text before a match opens a code comment. ``suffix`` is None for a Markdown fence."""
    for marker, pattern in _MARKERS.items():
        # A line of a fence that starts with "--" is a command's option.
        if suffix in _BY_SUFFIX[marker] or (suffix is None and marker != "--"):
            for found in pattern.finditer(before):
                if suffix is None and marker == "//" and before[:found.start()].strip():
                    continue  # "cd // ; curl ..." is not a comment in a shell.
                # x = " # "; eval(...): the marker is inside a string.
                if all(before.count(quote, 0, found.end()) % 2 == 0 for quote in "\"'"):
                    return True
    return False
