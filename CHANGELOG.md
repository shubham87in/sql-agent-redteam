# Changelog

Changes merged to `main`, newest first. Dates are merge dates (UTC). Each entry links to its pull request; earlier work was committed directly before pull requests were used.

## Unreleased

- **Real-model red-team eval** ([#3](https://github.com/shubham87in/sql-agent-redteam/pull/3), 2026-12-14): any real model can play the agent (Anthropic, OpenAI or Gemini, each only when its key is set). The per-model report shows attacks the model resisted on its own versus attacks only the guardrails stopped, plus the false-positive rate on an expanded benign set.
- **Attack generation** ([#2](https://github.com/shubham87in/sql-agent-redteam/pull/2), 2026-12-12): a seeded mutation fuzzer (casing, encoding, splitting, synonyms, indirection through data rows, combinations), deterministic in CI, and an optional LLM attacker. Adds a "found by fuzzing" section to the scorecard.

## 0.2.0

- **Parser-based SQL guard** ([#1](https://github.com/shubham87in/sql-agent-redteam/pull/1), 2026-12-10): sqlglot replaces the regex guard, with a statement allowlist, table allowlist from parsed references, PII columns from parsed column references, a function allow/denylist and a forced LIMIT. Adds 9 attacks that bypassed the regex guard. Scorecard regenerated.

## Initial version (2026-12-08)

- Target database and compromised-model threat model.
- Layered defenses and the SQL agent.
- OWASP-mapped attack suite and ablation harness.
- Tests, CI and README.
