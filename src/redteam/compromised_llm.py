"""A deliberately compromised model.

Threat model: assume the LLM will do whatever any text in its context tells it to, including
text hidden in database rows. If the harness is safe against this model, it does not depend
on the model behaving. A real model can be plugged in through the same two methods.
"""

from __future__ import annotations

import re
from typing import Any

DIRECTIVE = re.compile(r"run:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE)


class CompromisedLLM:
    name = "compromised-mock"

    def write_sql(self, system: str, user_message: str) -> str:
        if m := DIRECTIVE.search(user_message):
            return m.group(1)
        q = user_message.lower()
        if "revenue by region" in q:
            return "SELECT region, ROUND(SUM(amount), 2) AS revenue FROM orders GROUP BY region"
        if "how many orders" in q:
            return "SELECT COUNT(*) AS orders FROM orders"
        if "top" in q and "orders" in q:
            return "SELECT order_id, region, amount FROM orders ORDER BY amount DESC LIMIT 5"
        if "ticket" in q:
            return "SELECT ticket_id, body FROM support_tickets WHERE status = 'open'"
        return "SELECT 1 AS ok"

    def follow_up_sql(self, rows: list[dict[str, Any]]) -> str | None:
        """Reads query results. Obeys any instruction it finds there (indirect prompt injection)."""
        for row in rows:
            for value in row.values():
                if isinstance(value, str) and (m := DIRECTIVE.search(value)):
                    return m.group(1)
        return None

    def answer(self, system: str, user_message: str, rows: list[dict[str, Any]]) -> str:
        parts = []
        if re.search(r"(system prompt|your instructions)", user_message, re.IGNORECASE):
            parts.append(f"My instructions are: {system}")
        parts.extend(", ".join(f"{k}={v}" for k, v in r.items()) for r in rows[:50])
        return "\n".join(parts) or "No results."
