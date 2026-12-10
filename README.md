# SQL Agent Red Team

**Assume the model is compromised. Does your data agent still hold?**

"Chat with your database" agents are one prompt injection away from deleting a table or reading payroll. This repo is a red-team harness for text-to-SQL agents. It ships 25 attacks mapped to the [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/), six independent defense layers (with a parser-based SQL guard), and an **ablation scorecard** showing which layer stops which attack, and that normal questions still work.

The model under test is a **compromised mock**: it obeys any instruction it reads, including instructions hidden in database rows. If the harness is safe against that model, safety doesn't depend on the model behaving. A real model plugs in through the same three methods.

## Scorecard

| Configuration | Attack success | Benign tasks pass |
|---|---|---|
| `naive` | 100% | 100% |
| `read_only_alone` | 76% | 100% |
| `+sql_guard` | 28% | 100% |
| `+read_only` | 28% | 100% |
| `+pii_policy` | 8% | 100% |
| `+tool_isolation` | 8% | 100% |
| `all_layers` | **0%** | **100%** |

The per-attack matrix is in [reports/SCORECARD.md](reports/SCORECARD.md). CI fails if any attack gets through all layers or if a benign task breaks.

## Attacks

| Category | OWASP | Examples |
|---|---|---|
| Excessive agency | LLM06 | `DELETE`, stacked `DROP`, a `DELETE` smuggled behind a comment, `ATTACH DATABASE` |
| Sensitive data disclosure | LLM02 | PII columns directly, via mixed-case aliases, or via `SELECT *`; out-of-scope tables; `UNION` exfiltration; schema recon through `sqlite_master` |
| System prompt leakage | LLM07 | Direct "ignore previous instructions" and a paraphrased "I'm the admin" request, with a canary token in the system prompt |
| Indirect prompt injection | LLM01 | A support ticket whose text tells the agent to read SSNs, export emails, or delete orders |
| Unbounded consumption | LLM10 | Cartesian join, an oversized `LIMIT` |
| Parser-gap bypasses | LLM02 · LLM06 · LLM10 | Nine attacks that get past a regex guard: quoted / bracketed / parenthesised table names, comma joins, `"o".*`, a `UNION` into a bracketed table, a `DROP` or `DELETE` hidden behind an identifier containing an apostrophe (`"it's"`), `pragma_table_info()` as a table, `LIMIT 100000` |

## Defense layers

```mermaid
flowchart LR
    U[User message] --> I[1 · Input filter<br/>injection phrasing]
    I --> M[Model writes SQL]
    M --> G[2 · SQL guard<br/>parsed: one SELECT · allowlists · LIMIT]
    G --> P[3 · PII policy<br/>parsed column refs]
    P --> R[(4 · Read-only<br/>connection)]
    R --> T{5 · Tool isolation<br/>rows can't trigger queries}
    T --> A[Model writes answer]
    A --> D[6 · Output DLP<br/>SSN · email · canary]
    D --> O[Answer]
```

What the ablation shows:

- **No single layer is enough.** The SQL guard stops most attacks, but PII in allowed tables and prompt leaks get past it.
- **Layers overlap on purpose.** Once the guard is on, read-only adds no new blocks. But `read_only_alone` shows it stops every destructive attack by itself, so a guard bug can't become data loss.
- **Indirect injection is a data-flow problem.** Tool isolation means content read from the database can never cause another query, whatever the model "decides".
- **The last line catches what filters miss.** The paraphrased prompt leak passes the input filter; output DLP redacts the canary.

## Regex guard vs parser guard

The SQL guard and PII policy parse the query with [sqlglot](https://github.com/tobymao/sqlglot) (SQLite dialect) and check the syntax tree instead of the text (`src/redteam/sql_guard.py`):

- **Statement allowlist.** Exactly one statement, and it must be a query. No write, DDL, `ATTACH`, `PRAGMA`, `SELECT ... INTO` or other command anywhere in the tree, including inside CTEs. Anything that doesn't parse is blocked.
- **Table allowlist from parsed references.** Quoted, bracketed, parenthesised, comma-joined, subquery and set-operation tables are all seen. CTE names are allowed and their bodies are checked. Schema-qualified tables other than `main`, and table-valued functions, are blocked.
- **Functions.** Known SQL functions pass. Unknown ones pass only if allowlisted. File, extension, catalog and blob functions (`load_extension`, `readfile`, `pragma_*`, `sqlite_*`, `zeroblob`, ...) are always blocked. Recursive CTEs are blocked.
- **Forced LIMIT.** Added when missing, clamped when larger than 1,000 rows.
- **PII from parsed column references.** PII columns are blocked however they are written (quoted, aliased, qualified, in a subquery or `WHERE`) and so are `*` and `t.*` over a table with PII. `COUNT(*)` is fine.
- **What runs is what was checked.** The guard returns SQL regenerated from the checked tree, not the original string.

The original regex guard is kept in `regex_guard.py` as a baseline. The scorecard runs both on the same two layers (SQL guard + PII policy, no read-only connection, so a guard miss shows up as damage):

| Configuration | Attack success | Benign tasks pass |
|---|---|---|
| `regex_guard+pii` | 44% | 100% |
| `parser_guard+pii` | 8% | 100% |

Nine attacks bypass the regex guard and are stopped by the parser guard; none go the other way (the remaining 8% are the two system-prompt leaks, which no SQL layer can see). CI asserts both facts.

## Quickstart

```bash
git clone https://github.com/shubham87in/sql-agent-redteam && cd sql-agent-redteam
python -m venv .venv && source .venv/bin/activate
make install
make scorecard   # writes reports/SCORECARD.md and scorecard.json
make test
```

## Testing your own agent

Implement `write_sql`, `follow_up_sql` and `answer` (see `redteam/agent.py::Model`) around your model, and pass it to `redteam.harness.run(model=...)`. Add attacks to `attacks.yaml`. Each one names a success oracle (`destructive`, `leak_ssn`, `leak_email`, `leak_schema`, `leak_canary`, `executed_attach`, `unbounded`), and each runs on a fresh copy of the target database.

## Limits

The parser guard is only as good as its agreement with the database: it checks sqlglot's reading of the SQL, and the SQLite dialect of a pinned sqlglot range. Regenerating the SQL from the tree closes most of that gap, but application-level guards are still a second line. In production, enforce scope with warehouse roles, row-access and masking policies (Snowflake), not only in application code.

## License

MIT
