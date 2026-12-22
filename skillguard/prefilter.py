"""Find the few lines a rule could match before running its regular expression.

Most rules match nothing in most lines, and running all of them on every line is what makes a
scan slow. ``needs`` reads a compiled pattern and works out plain words that every match must
contain; ``Words`` then finds the lines that hold them with a plain text search. A line is only
skipped when it cannot match: for a pattern without such words, every line is a candidate.
"""

from __future__ import annotations

import re
from bisect import bisect_right
from functools import lru_cache

try:  # The standard library's own regex parser; it moved in Python 3.11.
    from re import _constants as sre, _parser as parser
except ImportError:
    import sre_constants as sre
    import sre_parse as parser

# One way to match a pattern: its shortest length, and sets of words of which each must be present.
Way = tuple[int, tuple[tuple[bytes, ...], ...]]

FEW = 100  # Texts to look at one by one instead of searching everything for the next word.

_ZERO_WIDTH = {sre.AT, sre.ASSERT, sre.ASSERT_NOT}
_REPEATS = {getattr(sre, name) for name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT") if hasattr(sre, name)}  # The last: 3.11.


def _letter(op, value) -> str | None:
    """The one lower-case character that an item of a pattern stands for."""
    if op is sre.LITERAL:
        return chr(value).lower()
    if op is sre.IN and all(kind is sre.LITERAL for kind, _ in value):
        letters = {chr(code).lower() for _, code in value}
        return letters.pop() if len(letters) == 1 else None
    return None


def _rarest_first(words: frozenset[str]) -> tuple[int, int]:
    return -min(map(len, words)), len(words)


def _needs(items) -> list[frozenset[str]]:
    """Sets of words for a sequence: each match contains at least one word of every set."""
    found: list[frozenset[str]] = []
    run = ""
    for op, value in [*items, (None, None)]:
        letter = None if op is None else _letter(op, value)
        if letter is not None:
            run += letter
            continue
        if op in _ZERO_WIDTH:
            continue
        # One letter is in almost every line, but one sign, such as a colon, is not.
        if len(run) > 1 or run and not run.isalnum() and not run.isspace():
            found.append(frozenset([run]))
        run = ""
        if op is sre.SUBPATTERN:
            found += _needs(value[-1])
        elif op in _REPEATS and value[0] > 0:
            found += _needs(value[2])
        elif op is sre.BRANCH:
            ways = [_needs(way) for way in value[1]]
            if all(ways):
                found.append(frozenset().union(*(min(way, key=_rarest_first) for way in ways)))
    return found


@lru_cache(maxsize=None)
def needs(pattern: re.Pattern) -> tuple[Way, ...]:
    """What a text must contain for ``pattern`` to match, for each of its top-level alternatives."""
    tree = parser.parse(pattern.pattern, pattern.flags)
    ways = tree[0][1][1] if len(tree) == 1 and tree[0][0] is sre.BRANCH else [tree]
    return tuple((way.getwidth()[0], tuple(tuple(map(_encode, words)) for words in sorted(_needs(way), key=_rarest_first)))
                 for way in ways)


def _encode(text: str) -> bytes:
    # Bytes, because one emoji would make a str four times as slow to search.
    return text.lower().encode("utf-8", "surrogatepass")


class Words:
    """An index over several texts that tells which of them a pattern could match."""

    def __init__(self, texts: list[str]):
        self._texts = [_encode(text) for text in texts]
        self._all = b"\n".join(self._texts)
        self._starts = [0]
        for text in self._texts:
            self._starts.append(self._starts[-1] + len(text) + 1)
        self._known: dict[bytes, set[int]] = {}

    def _having(self, word: bytes) -> set[int]:
        rows = self._known.get(word)
        if rows is not None:
            return rows
        rows = self._known[word] = set()
        if len(word) < 3:  # In so many texts that asking each one is faster.
            rows.update([row for row, text in enumerate(self._texts) if word in text])
            return rows
        at = self._all.find(word)
        while at >= 0:
            row = bisect_right(self._starts, at) - 1
            rows.add(row)
            at = self._all.find(word, self._starts[row + 1])
        return rows

    def candidates(self, pattern: re.Pattern) -> list[int]:
        """Positions of the texts in which ``pattern`` could match."""
        rows: set[int] = set()
        for width, sets in needs(pattern):
            found = None
            for words in sets:
                if found is None:
                    found = set().union(*map(self._having, words))
                elif len(found) > FEW:
                    found &= set().union(*map(self._having, words))
                else:
                    found = {row for row in found if any(word in self._texts[row] for word in words)}
                if not found:
                    break
            rows |= found if found is not None else {row for row, text in enumerate(self._texts) if len(text) >= width}
        return sorted(rows)
