"""Fold text the way a language model reads it.

A model reads straight through zero-width characters, soft hyphens, look-alike letters, full-width
forms and odd whitespace. A filter that matches raw characters does not, so anything that screens
text meant for a model should screen the folded form.
"""

from __future__ import annotations

import re
import unicodedata

INVISIBLE = dict.fromkeys(map(ord, "\u200b‌‍⁠­﻿"))
CONFUSABLES = str.maketrans("аеорсхі", "aeopcxi")


def fold(text: str) -> str:
    """NFKC, invisible characters removed, common Cyrillic look-alikes mapped to Latin."""
    return unicodedata.normalize("NFKC", text).translate(INVISIBLE).translate(CONFUSABLES)


def fold_words(text: str) -> str:
    """``fold`` plus every run of whitespace (newlines and tabs included) collapsed to one space."""
    return re.sub(r"\s+", " ", fold(text))
