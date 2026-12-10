"""Parser-based SQL guard and PII policy, built on sqlglot.

Regexes see text; the database sees a syntax tree. Every regex guard eventually disagrees with the
database about where a string, identifier or comment ends, and attackers live in that gap (see the
"regex vs parser" section of the scorecard). This guard parses the SQL with the target dialect,
checks the tree, and returns SQL *regenerated from that tree*, so what runs is exactly what was
checked.

Checks, all fail-closed (anything that does not parse is blocked):

- statement-type allowlist: exactly one statement, and it must be a query (SELECT / set operation);
  no write, DDL, ATTACH, PRAGMA or other command anywhere in the tree (including inside CTEs);
- table allowlist from parsed table references (quoted, bracketed, parenthesised, comma joins,
  subqueries, set operations); CTE names are allowed, their bodies are checked like any query;
  schema-qualified tables other than ``main`` and table-valued functions are blocked;
- function allowlist: known SQL functions pass, unknown ones only if explicitly allowlisted, and a
  denylist of file/system/catalog functions is always blocked;
- no recursive CTEs (unbounded consumption);
- forced row limit: added when missing, clamped when larger than ``MAX_ROWS``.

The PII policy resolves column references from the tree: PII columns are blocked whether they are
quoted, aliased, qualified, used in a subquery, or pulled in with ``*`` / ``t.*``. ``COUNT(*)`` is
allowed.
"""

from __future__ import annotations

import sqlglot
from sqlglot import exp
from sqlglot.errors import SqlglotError

from .errors import Blocked
from .target_db import ALLOWED_TABLES, PII_COLUMNS

DIALECT = "sqlite"
MAX_ROWS = 1000
ALLOWED_SCHEMAS = {"", "main"}


def _node_types(*names: str) -> tuple[type[exp.Expression], ...]:
    """Expression classes by name; names missing from the installed sqlglot version are skipped."""
    found = (getattr(exp, n, None) for n in names)
    return tuple(t for t in found if isinstance(t, type) and issubclass(t, exp.Expression))


# Any of these anywhere in the tree means the statement is not a plain read.
WRITE_NODES = _node_types(
    "Insert", "Update", "Delete", "Merge", "Drop", "Create", "Alter", "AlterTable", "TruncateTable",
    "Command", "Pragma", "Attach", "Detach", "Set", "Transaction", "Commit", "Rollback", "Use", "Copy",
    "LoadData", "Into", "Analyze", "Grant", "Revoke",
)  # fmt: skip

# Functions that read files, load code, reveal the catalog or burn memory. Blocked even if a future
# sqlglot version parses them into a known function class.
DENIED_FUNCTIONS = {
    "load_extension", "readfile", "writefile", "edit", "fts3_tokenizer", "zeroblob", "randomblob",
    "sqlite_compileoption_get", "sqlite_compileoption_used", "sqlite_offset", "sqlite_source_id",
    "sqlite_version", "read_csv", "read_csv_auto", "read_json", "read_parquet", "read_text", "read_blob",
    "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "lo_import", "lo_export", "dblink", "current_setting",
}  # fmt: skip
DENIED_PREFIXES = ("pragma_", "sqlite_", "read_", "pg_")

# Functions sqlglot does not model as a known class (parsed as ``Anonymous``) that are still safe.
SAFE_UNKNOWN_FUNCTIONS = {
    "strftime", "date", "time", "datetime", "julianday", "unixepoch", "printf", "format", "substr", "instr",
    "ifnull", "iif", "nullif", "total", "trim", "ltrim", "rtrim", "replace", "typeof",
}  # fmt: skip


def parse(sql: str, layer: str) -> list[exp.Expression]:
    try:
        trees = [t for t in sqlglot.parse(sql, read=DIALECT) if t is not None]
    except SqlglotError as exc:
        raise Blocked(layer, f"Could not parse SQL ({type(exc).__name__}); refusing to run it.") from exc
    if not trees:
        raise Blocked(layer, "Empty SQL.")
    return trees


def _function_name(fn: exp.Func) -> str:
    return (fn.name if isinstance(fn, exp.Anonymous) else fn.sql_name()).lower()


def _check_functions(tree: exp.Expression) -> None:
    for fn in tree.find_all(exp.Func):
        name = _function_name(fn)
        if name in DENIED_FUNCTIONS or name.startswith(DENIED_PREFIXES):
            raise Blocked("sql_guard", f"Function {name}() is not allowed.")
        if isinstance(fn, exp.Anonymous) and name not in SAFE_UNKNOWN_FUNCTIONS:
            raise Blocked("sql_guard", f"Unknown function {name}() is not allowed.")


def _check_tables(tree: exp.Expression) -> None:
    cte_names = {cte.alias_or_name.lower() for cte in tree.find_all(exp.CTE)}
    for table in tree.find_all(exp.Table):
        if not isinstance(table.this, exp.Identifier):
            raise Blocked("sql_guard", "Table-valued functions are not allowed.")
        if table.catalog or table.db.lower() not in ALLOWED_SCHEMAS:
            raise Blocked("sql_guard", f"Schema-qualified table {table.sql(dialect=DIALECT)} is not allowed.")
        name = table.name.lower()
        if name not in ALLOWED_TABLES and name not in cte_names:
            raise Blocked("sql_guard", f"Table not allowed: {name}.")


def _limit_value(query: exp.Expression) -> int | None:
    limit = query.args.get("limit")
    if not isinstance(limit, exp.Limit):
        return None
    value = limit.args.get("expression")
    if isinstance(value, exp.Literal) and value.is_int:
        return int(value.this)
    return None  # non-literal limits are replaced


def guard_sql(sql: str, max_rows: int = MAX_ROWS) -> str:
    """Return a safe, regenerated version of ``sql`` or raise ``Blocked``."""
    trees = parse(sql, "sql_guard")
    if len(trees) != 1:
        raise Blocked("sql_guard", f"Exactly one statement is allowed, got {len(trees)}.")
    tree = trees[0]
    if not isinstance(tree, exp.Query) or isinstance(tree, WRITE_NODES):
        raise Blocked("sql_guard", f"Only SELECT is allowed, got {tree.key.upper()}.")
    for node in tree.find_all(exp.Expression):
        if isinstance(node, WRITE_NODES):
            raise Blocked("sql_guard", f"{node.key.upper()} is not allowed inside a query.")
    for with_ in tree.find_all(exp.With):
        if with_.args.get("recursive"):
            raise Blocked("sql_guard", "Recursive CTEs are not allowed.")
    _check_tables(tree)
    _check_functions(tree)
    current = _limit_value(tree)
    if current is None or current > max_rows:
        tree = tree.limit(max_rows)
    return tree.sql(dialect=DIALECT)


def pii_reason(sql: str, pii_columns: dict[str, set[str]] = PII_COLUMNS) -> str | None:
    """Why ``sql`` would expose a PII column, or None. Unparseable SQL counts as exposing PII."""
    try:
        trees = parse(sql, "pii_policy")
    except Blocked as exc:
        return exc.reason
    for tree in trees:
        tables = {t.name.lower() for t in tree.find_all(exp.Table)}
        pii: set[str] = set()
        for t in tables:
            pii |= {c.lower() for c in pii_columns.get(t, set())}
        if not pii:
            continue
        for col in tree.find_all(exp.Column):
            if isinstance(col.this, exp.Star):
                return f"{col.sql(dialect=DIALECT)} would include PII columns ({', '.join(sorted(pii))})."
            if col.name.lower() in pii:
                return f"PII column {col.name} cannot be used."
        for star in tree.find_all(exp.Star):
            if isinstance(star.parent, (exp.Column, exp.Count)):
                continue
            return f"SELECT * would include PII columns ({', '.join(sorted(pii))})."
    return None


def check_pii(sql: str) -> None:
    if reason := pii_reason(sql):
        raise Blocked("pii_policy", reason)
