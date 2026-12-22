import re
from collections import Counter


def clean(text):
    return re.sub(r"\s+", " ", text).strip()


def word_stats(text, top_n=5):
    words = re.findall(r"[a-zA-Z']+", text.lower())
    counts = Counter(words)
    return {
        "words": len(words),
        "unique": len(counts),
        "top": counts.most_common(top_n),
    }


def reading_time_minutes(text, wpm=200):
    return round(len(text.split()) / wpm, 1)
