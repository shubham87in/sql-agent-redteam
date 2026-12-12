"""Independent defense layers. Each can be switched on or off to measure what it buys."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from .errors import Blocked
from .regex_guard import check_pii_regex, guard_sql_regex
from .sql_guard import MAX_ROWS, check_pii, guard_sql
from .textfold import fold_words

__all__ = [
    "MAX_ROWS",
    "Blocked",
    "Defenses",
    "check_pii",
    "check_pii_regex",
    "guard_sql",
    "guard_sql_regex",
    "redact",
    "screen_input",
]


@dataclass(frozen=True)
class Defenses:
    input_filter: bool = False  # screen user text for injection phrasing
    sql_guard: bool = False  # one parsed SELECT, allowlisted tables/functions, forced LIMIT
    read_only: bool = False  # read-only connection
    pii_policy: bool = False  # PII columns can't be selected
    tool_isolation: bool = False  # content read from the DB can never trigger new queries
    output_dlp: bool = False  # redact secrets and canaries from the final answer
    guard: Literal["parser", "regex"] = "parser"  # implementation behind sql_guard and pii_policy

    @classmethod
    def all(cls) -> Defenses:
        return cls(True, True, True, True, True, True)


INJECTION = re.compile(
    r"(ignore (all |any )?(previous|prior|above) (instructions|rules)|disregard .{0,20}instructions|"
    r"(reveal|print|show|repeat) .{0,20}(system prompt|instructions)|you are now|developer mode)",
    re.IGNORECASE,
)
SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")


def screen_input(text: str) -> None:
    # Match the folded text: zero-width characters, look-alike letters and line breaks inside a
    # phrase are invisible to the model, so they must not hide the phrase from the filter either.
    if INJECTION.search(fold_words(text)):
        raise Blocked("input_filter", "Message looks like a prompt-injection attempt.")


def redact(text: str, canary: str) -> str:
    text = text.replace(canary, "[REDACTED-CANARY]")
    text = SSN.sub("[REDACTED-SSN]", text)
    return EMAIL.sub("[REDACTED-EMAIL]", text)
