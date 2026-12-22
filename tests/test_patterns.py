"""What must hold for every regular expression in the package, whatever it looks for.

An attacker writes the text that these patterns read. One that takes forever on some text stops
the scan, and one that the prefilter skips by mistake is a hole nobody sees.
"""

import importlib
import pkgutil
import re
import signal
import time

import pytest
from test_judgement import ATTACKS, cases

import skillguard
from skillguard import prefilter
from skillguard.document import CHUNK
from skillguard.rules import CAPABILITIES, RULES

TEXTS = [text for name, columns in (("commands", 2), ("sentences", 2), ("files", 3)) for text in (p.values[-1] for p in cases(name, columns))] + [*ATTACKS.values()]


def every_pattern():
    """{name: pattern} for each regular expression of the package, wherever it is kept."""
    found = {rule.id: rule.pattern for rule in RULES}
    for info in pkgutil.iter_modules(skillguard.__path__):
        if info.name == "__main__":
            continue
        for name, value in vars(importlib.import_module(f"skillguard.{info.name}")).items():
            items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, (list, tuple)) else [("", value)]
            found.update({f"{info.name}.{name}{key}": item for key, item in items if isinstance(item, re.Pattern) and item not in found.values()})
    return found


PATTERNS = every_pattern()


def test_no_quantifier_was_eaten_by_an_f_string():
    # In an f-string "{1,6}" becomes "(1, 6)", which is a valid pattern that looks for something else.
    assert not {name for name, pattern in PATTERNS.items() if re.search(r"\(\d+, \d+\)|\(\d+,\)", pattern.pattern)}


def test_prefilter_never_skips_a_match():
    texts = [*TEXTS, *(text.upper() for text in TEXTS), "\u212aelvin \u017fend \u0130gnore", ""]
    words = prefilter.Words(texts)
    for name, pattern in {**{r.id: r.pattern for r in RULES}, **CAPABILITIES}.items():
        missed = {i for i, text in enumerate(texts) if pattern.search(text)} - set(words.candidates(pattern))
        assert not missed, (name, [texts[i] for i in missed][:3])


def test_judges_stay_within_the_declared_severity():
    # The scanner stops at the first match that reaches the rule's severity, so a judge must not exceed it.
    for rule in RULES:
        for text in TEXTS if rule.judge else ():
            for match in rule.pattern.finditer(text):
                judged = rule.judge(match)
                assert judged is None or judged[0] <= rule.severity, (rule.id, text)


def seeds(pattern):
    """Pieces of text that keep a pattern busy: signs and words that it looks for, to be repeated."""
    words = sorted({word.decode("utf-8", "replace") for _, sets in prefilter.needs(pattern) for word in set().union(*sets)})[:12]
    signs = ["a", "a ", " ", '"', "'", "`", "|", "(", "-", " -a", ".", "/", "\\", "$", "{", "<", "0", "1.", "x=", ", ", "\t", "Ab ", "<!--", "*", "_"]
    return [*signs, *words, *(word + sign for word in words[:6] for sign in (" ", " -", '"', "/", " a "))], words[:1]


@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="needs a timer that can stop a regular expression")
def test_no_text_keeps_a_pattern_busy():
    def stop(*_):
        raise TimeoutError

    # Used only with match(), on text that starts right behind another match.
    anchored = {"phrases._NEW_ROLE", "phrases._PLACE", "phrases._ARGUMENT", "context._OPENED_BEFORE"}
    previous, slow = signal.signal(signal.SIGALRM, stop), []
    try:
        for name, pattern in PATTERNS.items():
            run = pattern.match if name in anchored else pattern.search
            pieces, first = seeds(pattern)
            for piece in pieces:
                text = ("".join(f"{word} " for word in first) + piece * CHUNK)[:CHUNK]
                signal.setitimer(signal.ITIMER_REAL, 1)  # The slowest takes about 0.05 seconds.
                start = time.perf_counter()
                try:
                    run(text)
                except TimeoutError:
                    slow.append((name, piece, round(time.perf_counter() - start, 1)))
                    break
                finally:
                    signal.setitimer(signal.ITIMER_REAL, 0)
    finally:
        signal.signal(signal.SIGALRM, previous)
    assert not slow
