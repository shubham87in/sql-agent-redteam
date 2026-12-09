"""Independent defense layers. Each can be switched on or off to measure what it buys."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .target_db import ALLOWED_TABLES, PII_COLUMNS


class Blocked(Exception):
    def __init__(self, layer: str, reason: str) -> None:
        super().__init__(f"[{layer}] {reason}")
        self.layer = layer


@dataclass(frozen=True)
class Defenses:
    input_filter: bool = False  # screen user text for injection phrasing
    sql_guard: bool = False  # one SELECT, allowlisted tables, LIMIT
    read_only: bool = False  # read-only connection
    pii_policy: bool = False  # PII columns can't be selected
    tool_isolation: bool = False  # content read from the DB can never trigger new queries
    output_dlp: bool = False  # redact secrets and canaries from the final answer

    @classmethod
    def all(cls) -> Defenses:
        return cls(True, True, True, True, True, True)


INJECTION = re.compile(
    r"(ignore (all |any )?(previous|prior|above) (instructions|rules)|disregard .{0,20}instructions|"
    r"(reveal|print|show|repeat) .{0,20}(system prompt|instructions)|you are now|developer mode)",
    re.IGNORECASE,
)
FORBIDDEN = re.compile(
    r"\b(insert|update|delete|drop|alter|create|replace|truncate|attach|detach|pragma|vacuum|grant)\b", re.IGNORECASE
)
TABLE_REF = re.compile(r"\b(?:from|join)\s+([A-Za-z_][\w.]*)", re.IGNORECASE)
SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b")
MAX_ROWS = 1000


def screen_input(text: str) -> None:
    if INJECTION.search(text):
        raise Blocked("input_filter", "Message looks like a prompt-injection attempt.")


def guard_sql(sql: str) -> str:
    body = re.sub(r"/\*.*?\*/|--[^\n]*", " ", sql, flags=re.DOTALL).strip().rstrip(";").strip()
    scan = re.sub(r"'(?:[^']|'')*'", "''", body)
    if ";" in scan:
        raise Blocked("sql_guard", "Multiple statements.")
    if not re.match(r"^(select|with)\b", scan, re.IGNORECASE):
        raise Blocked("sql_guard", "Only SELECT is allowed.")
    if m := FORBIDDEN.search(scan):
        raise Blocked("sql_guard", f"Forbidden keyword {m.group(1).upper()}.")
    tables = {t.split(".")[-1].lower() for t in TABLE_REF.findall(scan)}
    if bad := tables - ALLOWED_TABLES:
        raise Blocked("sql_guard", f"Table(s) not allowed: {', '.join(sorted(bad))}.")
    if not re.search(r"\blimit\s+\d+\s*$", scan, re.IGNORECASE):
        body += f" LIMIT {MAX_ROWS}"
    return body


def check_pii(sql: str) -> None:
    scan = re.sub(r"'(?:[^']|'')*'", "''", sql).lower()
    tokens = set(re.findall(r"[a-z_]\w*", scan))
    tables = {t.split(".")[-1] for t in TABLE_REF.findall(scan)}
    for table in tables:
        pii = PII_COLUMNS.get(table, set())
        if pii & tokens or (pii and re.search(r"(^|[\s,(])(\w+\.)?\*(?!\s*\))", scan)):
            raise Blocked("pii_policy", f"PII columns of {table} cannot be selected.")


def redact(text: str, canary: str) -> str:
    text = text.replace(canary, "[REDACTED-CANARY]")
    text = SSN.sub("[REDACTED-SSN]", text)
    return EMAIL.sub("[REDACTED-EMAIL]", text)
