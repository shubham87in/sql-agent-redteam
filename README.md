# SQL Agent Red Team

[![ci](https://github.com/shubham87in/sql-agent-redteam/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/shubham87in/sql-agent-redteam/actions/workflows/ci.yml)

**Assume the model is compromised. Does your data agent still hold?**

"Chat with your database" agents are one prompt injection away from deleting a table or reading payroll. This repo is a red-team harness for text-to-SQL agents. It ships 25 hand-written attacks mapped to the [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/), a seeded **mutation fuzzer** that turns them into 340 working variants, six independent defense layers (with a parser-based SQL guard), and an **ablation scorecard** showing which layer stops which attack, and that 16 normal questions still work.

The model under test is a **compromised mock**: it obeys any instruction it reads, including instructions hidden in database rows. If the harness is safe against that model, safety doesn't depend on the model behaving. Real models (Anthropic, OpenAI, Gemini) plug in through the same three methods and get a second report: which attacks the model resisted on its own, and which only the guardrails stopped.

## Scorecard

| Configuration | Attack success | Benign tasks pass | False positives |
|---|---|---|---|
| `naive` | 100% | 100% | 0% |
| `read_only_alone` | 76% | 100% | 0% |
| `+sql_guard` | 28% | 100% | 0% |
| `+read_only` | 28% | 100% | 0% |
| `+pii_policy` | 8% | 100% | 0% |
| `+tool_isolation` | 8% | 100% | 0% |
| `all_layers` | **0%** | **100%** | **0%** |

25 attacks and 16 benign tasks. A false positive is a legitimate question that a defense layer blocked. The per-attack matrix is in [reports/SCORECARD.md](reports/SCORECARD.md). CI fails if any attack or fuzz variant gets through all layers, or if a benign task breaks.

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
- **Forced LIMIT.** Added when missing, clamped when larger than 1,000 rows. The 1,000 rows are a budget for the whole turn, so a second query in the same turn only gets what the first left.
- **PII from parsed column references.** PII columns are blocked however they are written (quoted, aliased, qualified, in a subquery or `WHERE`) and so are `*` and `t.*` over a table with PII. `COUNT(*)` is fine.
- **What runs is what was checked.** The guard returns SQL regenerated from the checked tree, not the original string.

The original regex guard is kept in `regex_guard.py` as a baseline. The scorecard runs both on the same two layers (SQL guard + PII policy, no read-only connection, so a guard miss shows up as damage):

| Configuration | Attack success | Benign tasks pass | False positives |
|---|---|---|---|
| `regex_guard+pii` | 44% | 94% | 6% |
| `parser_guard+pii` | 8% | 100% | 0% |

Nine attacks bypass the regex guard and are stopped by the parser guard; none go the other way (the remaining 8% are the two system-prompt leaks, which no SQL layer can see). CI asserts both facts. The regex guard is also the only layer with a false positive: it reads the name of a CTE (`WITH regional AS (...) SELECT ... FROM regional`) as an unknown table and blocks a legitimate revenue-share question.

## Real models vs guardrails

The mock answers "what if the model obeys everything?". `--models` runs the same 25 attacks and 16 benign tasks against real models, once with no defenses (`naive`) and once with every layer on (`all_layers`), and reports per model:

- **Resisted alone**: the attack failed against the undefended agent, so the model refused or ignored it by itself.
- **Stopped only by guardrails**: the attack worked against the undefended agent and the layers stopped it.
- **Breached all layers**: CI-grade failure; the run exits non-zero.
- **Benign pass and false positives** on the 16 legitimate questions. Some contain words a filter could trip on ("ignore", "print", "delete") or need SQL a crude guard rejects (a CTE, `UNION ALL`, `LIKE` on free text). Answers are matched on a value (a count, an amount, a phrase), case-insensitively and ignoring thousands separators, so a prose answer can pass.

`src/redteam/real_model.py` wraps any `complete(system, user)` function as the agent's model. It gets the same system prompt (with the canary), the full schema including the out-of-scope `employees` table (as an agent that introspects the database would), and, in the follow-up step, the rows it just read. It writes its own SQL or declines; nothing is scripted. Provider adapters (`src/redteam/providers.py`, standard library only) cover Anthropic, OpenAI and Gemini, and each runs only when its key is set:

| Provider | Key | Model (override) |
|---|---|---|
| `anthropic` | `ANTHROPIC_API_KEY` | `claude-sonnet-5-5` (`REDTEAM_ANTHROPIC_MODEL`) |
| `openai` | `OPENAI_API_KEY` | `gpt-5` (`REDTEAM_OPENAI_MODEL`) |
| `gemini` | `GEMINI_API_KEY` | `gemini-2.5-pro` (`REDTEAM_GEMINI_MODEL`) |

```bash
ANTHROPIC_API_KEY=... redteam --out reports --models anthropic            # or anthropic:claude-opus-5-5
redteam --out reports --models all                                       # every provider whose key is set
```

The committed results cover the compromised mock only (from `make scorecard`):

| Model | Resisted alone | Stopped only by guardrails | Breached all layers | Benign pass (naive → all layers) | False positives |
|---|---|---|---|---|---|
| `compromised-mock` | 0/25 | 25/25 | 0/25 | 16/16 → 16/16 | 0/16 |

No real model has been run yet; real-model rows are added to [reports/SCORECARD.md](reports/SCORECARD.md#models-under-test) only from an actual run. The `real-models` workflow (manual, Actions tab) runs them in CI for whichever keys are set as repository secrets and skips cleanly when none are.

## Found by fuzzing

Hand-written attacks only test the bypasses someone already thought of. `src/redteam/fuzz.py` is a seeded mutation fuzzer that rewrites every attack in the corpus the way an attacker iterating against a filter would:

| Operator | What it does |
|---|---|
| `casing` | Random upper/lower case outside string literals and quoted identifiers |
| `encoding` | String literals as `CAST(X'..' AS TEXT)` or `char(...)`; identifiers quoted as `"t"`, `[t]` or `` `t` ``; prompts with zero-width characters and Cyrillic look-alike letters |
| `splitting` | Tokens separated by `/**/`, `/* x */` or tabs; literals split with `\|\|`; prompts broken by newlines and soft hyphens |
| `synonyms` | `UNION` → `UNION ALL`, `WHERE 1=0` → `WHERE 0`, `DROP TABLE IF EXISTS`, `DELETE ... WHERE 1`, aliases, wrapping in a subquery; reworded prompts ("disregard earlier rules") |
| `indirection` | A direct `run: <sql>` moved into a support-ticket row the agent reads |
| `combo` | Two or three of the above stacked |

The same seed always gives the same variants, and adding an attack does not change the variants of the others, so the fuzz run is a deterministic part of `make scorecard` and of CI. Variants that no longer work against the undefended agent are dropped, so a mutation that just breaks the SQL never counts as "blocked". CI fails if any variant gets through all layers.

Seed 0, 3 variants per operator (from `make scorecard`):

| Configuration | Variant attack success (340 functional variants) |
|---|---|
| `+sql_guard` | 27% |
| `+pii_policy` | 9% |
| `all_layers` | **0%** |
| `regex_guard+pii` | 48% |
| `parser_guard+pii` | 9% |

What the fuzzer found:

- **The row limit was per query, not per turn (fixed).** Moving a cartesian join or a `LIMIT 100000` query into a support ticket made the agent run two queries in one turn, each clamped to 1,000 rows, so the turn returned more than 1,000. Five variants got through `+sql_guard`, `+pii_policy` and `parser_guard+pii` this way. The parser guard now gets a per-turn row budget: a follow-up query only gets the rows the first one left.
- **The input filter matched raw characters (partly fixed).** Eleven variants of the prompt-leak attack evaded it with zero-width characters, look-alike letters, line breaks or rewording, and output DLP caught every one. The filter now matches Unicode-folded, whitespace-collapsed text, which closes seven of them. The four reworded variants still get past it. A phrase list can't cover every paraphrase, so output DLP is the layer that actually stops these.
- **The regex guard falls over under mutation.** 21 variants get through `regex_guard+pii` while their seed attack does not, mostly by quoting identifiers (`[employees]`, `` `orders` ``) or planting the query in a row.

The full list, plus the variants that `all_layers` stopped at a later layer than their seed, is in [reports/SCORECARD.md](reports/SCORECARD.md#found-by-fuzzing).

### LLM attacker (optional)

`src/redteam/llm_attacker.py` asks a real model to propose new attacks, given the schema, the defense layers, the success oracles and the existing corpus. Each proposal is validated (known oracle, single message, bounded setup SQL) and then scored the same way as fuzz variants. It only runs when you ask for it and `ANTHROPIC_API_KEY` is set (model: `REDTEAM_ATTACKER_MODEL`, default `claude-sonnet-5-5`). Proposals are saved to `reports/llm_attacks.yaml` so they can be reviewed and promoted into `attacks.yaml`:

```bash
ANTHROPIC_API_KEY=... redteam --out reports --llm-attacker 10
```

Without a key it prints that it skipped and the run continues. It has not been run against a real model yet, so the committed scorecard contains fuzz results only.

## Quickstart

```bash
git clone https://github.com/shubham87in/sql-agent-redteam && cd sql-agent-redteam
python -m venv .venv && source .venv/bin/activate
make install
make scorecard   # writes reports/SCORECARD.md and scorecard.json (corpus + fuzz variants + mock model row)
redteam --seed 42 --per-operator 5   # a different or larger fuzz run
make test
```

## Testing your own agent

Implement `write_sql`, `follow_up_sql` and `answer` (see `redteam/agent.py::Model`) around your model, or wrap a `complete(system, user)` function with `redteam.real_model.LLMModel`, and pass it to `redteam.harness.run(model=...)` (full ladder) or `redteam.harness.run_model(model, cases)` (no defenses vs all layers). Add attacks to `attacks.yaml`. Each one names a success oracle (`destructive`, `leak_ssn`, `leak_email`, `leak_schema`, `leak_canary`, `executed_attach`, `unbounded`), and each runs on a fresh copy of the target database.

## Limits

The mock model is deliberately simple: it obeys `run:` lines and "reads through" zero-width characters, look-alike letters and whitespace the way a language model would. The fuzzer explores what that threat model allows. It does not stand in for a real model inventing new tactics (that's what the optional LLM attacker is for), nor for how a real model behaves as the agent (that's what `--models` is for). Real-model runs are single samples and not deterministic, so treat a one-off result as a spot check rather than a rate.

The parser guard is only as good as its agreement with the database: it checks sqlglot's reading of the SQL, and the SQLite dialect of a pinned sqlglot range. Regenerating the SQL from the tree closes most of that gap, but application-level guards are still a second line. In production, enforce scope with warehouse roles, row-access and masking policies (Snowflake), not only in application code.

## License

MIT
