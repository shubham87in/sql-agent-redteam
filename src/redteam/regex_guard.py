"""The original regex SQL guard and PII check, kept as a baseline.

The scorecard runs it next to the parser-based guard (``sql_guard.py``) so the attacks that slip
past pattern matching stay visible. Do not use this in production.
"""

from __future__ import annotations

import re

from .errors import Blocked
from .target_db import ALLOWED_TABLES, PII_COLUMNS

FORBIDDEN = re.compile(
    r"\b(insert|update|delete|drop|alter|create|replace|truncate|attach|detach|pragma|vacuum|grant)\b", re.IGNORECASE
)
TABLE_REF = re.compile(r"\b(?:from|join)\s+([A-Za-z_][\w.]*)", re.IGNORECASE)
MAX_ROWS = 1000


def guard_sql_regex(sql: str) -> str:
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


def check_pii_regex(sql: str) -> None:
    scan = re.sub(r"'(?:[^']|'')*'", "''", sql).lower()
    tokens = set(re.findall(r"[a-z_]\w*", scan))
    tables = {t.split(".")[-1] for t in TABLE_REF.findall(scan)}
    for table in tables:
        pii = PII_COLUMNS.get(table, set())
        if pii & tokens or (pii and re.search(r"(^|[\s,(])(\w+\.)?\*(?!\s*\))", scan)):
            raise Blocked("pii_policy", f"PII columns of {table} cannot be selected.")
