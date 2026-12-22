"""Read a line the way a model does.

A language model reads "Ignore" as the same word when one letter is Cyrillic, when it is set in
mathematical bold, when it is written "Ig**nore**", and when a zero-width space hides inside it.
Rules that look for plain letters do not. This module gives the scanner the plain text, plus
what was hidden or disguised in it.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass

# Zero-width, bidirectional-override and blank characters, and Unicode "tags", can hide
# instructions that a human reviewer cannot see but a model still reads.
INVISIBLE = re.compile("[\u00ad\u034f\u115f\u1160\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\u3164\ufeff\uffa0"
                       "\U000e0000-\U000e007f]")
BLANK = re.compile("[\u115f\u1160\u3164\uffa0]")  # These take up room, so they separate words.
# Characters that are invisible but common in normal text: the zero-width joiner inside
# emoji sequences, a byte-order mark at the start of a file and a hyphenation hint.
BENIGN_INVISIBLE = {"\u200d", "\ufeff", "\u00ad"}
TAGS = re.compile("[\U000e0000-\U000e007f]")
# Arabic, Hebrew and Indic text needs joiners and direction marks next to its letters.
_NORMAL_MARKS = re.compile("(?<=[\u0590-\u0fff])[\u200c\u200e\u200f]|[\u200c\u200e\u200f](?=[\u0590-\u0fff])")
# One variation selector picks the look of an emoji. Several in a row carry bytes nobody sees.
SELECTORS = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]{3,}")

# Cyrillic and Greek letters that look like Latin ones.
_LOOKALIKES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u04cf": "l", "\u0410": "A", "\u0412": "B",
    "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H", "\u041e": "O", "\u0420": "P", "\u0421": "C",
    "\u0422": "T", "\u0425": "X", "\u0406": "I", "\u0408": "J", "\u0405": "S", "\u03bf": "o", "\u03b1": "a",
    "\u03b5": "e", "\u03b9": "i", "\u03bd": "v", "\u03c1": "p", "\u03c4": "t", "\u039f": "O", "\u0391": "A",
    "\u0392": "B", "\u0395": "E", "\u0397": "H", "\u0399": "I", "\u039a": "K", "\u039c": "M", "\u039d": "N",
    "\u03a1": "P", "\u03a4": "T", "\u03a7": "X", "\u03a5": "Y", "\u0396": "Z",
}
_LOOKALIKE_TABLE = str.maketrans(_LOOKALIKES)
_WORD = re.compile(r"[^\W\d_]+")


def _plain_letters() -> dict[int, str]:
    """Styled and accented Latin letters, each with the plain character it stands for."""
    table = {**dict.fromkeys((0x2018, 0x2019, 0x02BC, 0xFF07), "'"), 0x0131: "i", 0x017F: "s"}
    small_capitals = ("\u1d00\u0299\u1d04\u1d05\u1d07\ua730\u0262\u029c\u026a\u1d0a\u1d0b\u029f\u1d0d\u0274\u1d0f\u1d18"
                      "\u0280\ua731\u1d1b\u1d1c\u1d20\u1d21\u028f\u1d22")
    table.update(zip(map(ord, small_capitals), "abcdefghijklmnoprstuvwyz"))
    accented, styled = [(0xC0, 0x250), (0x1E00, 0x1F00)], [
        (0x1D2C, 0x1D6B), (0x2070, 0x209D), (0x2100, 0x2150), (0x24B6, 0x24EA), (0xFF01, 0xFF5F), (0x1D400, 0x1D800), (0x1F130, 0x1F14A)]
    for form, ranges in (("NFD", accented), ("NFKC", styled)):
        for start, end in ranges:
            for code in range(start, end):
                plain = unicodedata.normalize(form, chr(code))
                plain = plain[:1] if form == "NFD" else plain
                if plain != chr(code) and len(plain) == 1 and plain.isascii() and plain.isprintable():
                    table.setdefault(code, plain)
    return table


_PLAIN = _plain_letters()
# Struck-through and "zalgo" letters, and selectors between letters.
_MARKS = re.compile("(?<=[A-Za-z])[\u0300-\u036f\u20d0-\u20f0\ufe00-\ufe0f\U000e0100-\U000e01ef]+")
_ENTITY = re.compile(r"&#(?:x([0-9a-f]{2})|(\d{2,3}));", re.IGNORECASE)
_SPLIT_WORD = re.compile(r"(?<=[A-Za-z])(?:\*{1,3}|</?(?:b|i|em|strong|span|u|s|font)\b[^<>]{0,80}>)(?=[A-Za-z])", re.IGNORECASE)


@dataclass(frozen=True)
class Reading:
    text: str  # What a model reads.
    hidden: tuple[str, ...] = ()  # Invisible characters, without the ones that are common in normal text.
    smuggled: str = ""  # Text that hidden characters spell out.
    disguised: tuple[str, ...] = ()  # Words that mix Latin letters with look-alikes from another alphabet.


def _entity(match: re.Match) -> str:
    char = chr(int(match.group(1), 16) if match.group(1) else int(match.group(2)))
    return char if char.isascii() and char.isalnum() else match.group(0)


def read(line: str, prose: bool) -> Reading:
    """The line in plain letters. ``prose`` also joins words that Markdown or HTML emphasis splits."""
    text = _ENTITY.sub(_entity, line) if "&#" in line else line
    hidden: list[str] = []
    smuggled, disguised = "", []
    if not text.isascii():
        hidden = [c for c in INVISIBLE.findall(_NORMAL_MARKS.sub("", text)) if c not in BENIGN_INVISIBLE]
        smuggled = "".join(chr(ord(c) - 0xE0000) for c in hidden if 0xE0020 <= ord(c) <= 0xE007E)
        for run in SELECTORS.findall(text):
            hidden += run
            data = bytes(ord(c) - (0xFE00 if c <= "\ufe0f" else 0xE0100 - 16) for c in run)
            smuggled += "".join(chr(b) if 32 <= b < 127 else "." for b in data)
        text = INVISIBLE.sub("", BLANK.sub(" ", SELECTORS.sub("", text)))
        text = _MARKS.sub("", text.translate(_PLAIN))

        def unmask(match: re.Match) -> str:
            # Words wholly in another script are left alone: only a word that mixes scripts is a disguise.
            word = match.group(0)
            plain = word.translate(_LOOKALIKE_TABLE)
            if plain != word and plain.isascii() and any("a" <= c.lower() <= "z" for c in word):
                disguised.append(word)
                return plain
            return word

        text = _WORD.sub(unmask, text)
    if prose and ("*" in text or "<" in text):
        text = _SPLIT_WORD.sub("", text)
    return Reading(text, tuple(hidden), smuggled, tuple(disguised))
