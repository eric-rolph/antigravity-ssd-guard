#!/usr/bin/env python3
"""Antigravity SSD Guard — Static Code Auditor for SSD Write-Amplification Anti-Patterns.

Zero-dependency (Python 3.10+ stdlib) analyzer that detects accidental SSD
write-amplification bugs before they ship — covering both the Antigravity
LogProgress pattern (full-file rewrites in loops/timers) and the Intel CIP
esrv_svc.exe pattern (unbatched SQLite commits & rollback-journal 4 KB thrashing).

Rules:
  SSD001 [HIGH]   Full-file overwrite (`write_text`, `open(..., "w")`, `writeFileSync`,
                  `os.WriteFile`, `fs::write`) to a non-varying path inside a loop or timer.
  SSD002 [HIGH]   Unbatched SQLite `commit()` / per-row write inside a loop or timer
                  (batch writes in memory & commit on an interval/batch size for ~97% less wear).
  SSD003 [MED/HI] Persistent SQLite DB written without `journal_mode=WAL`, or `VACUUM`
                  executed inside a loop/timer.
  SSD004 [HIGH]   Explicit `fsync` / `fdatasync` / `sync_all` called inside a loop or timer.
  SSD005 [MEDIUM] Unrotated `logging.FileHandler` in a long-running daemon/server file.

Suppress intentional cases inline with `# ssd-guard-ignore` or `// ssd-guard-ignore`
(optionally scoped by rule ID, e.g. `# ssd-guard-ignore: SSD001`).
"""
from __future__ import annotations

import argparse
import ast
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any
import warnings

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        ".next",
        ".nuxt",
        "vendor",
        ".tox",
        "coverage",
        "site-packages",
        "dist-packages",
    }
)

PY_EXTS = frozenset({".py", ".pyw"})
JS_EXTS = frozenset({".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"})
GO_EXTS = frozenset({".go"})
RS_EXTS = frozenset({".rs"})
ALL_EXTS = PY_EXTS | JS_EXTS | GO_EXTS | RS_EXTS

TEST_FILE_RE = re.compile(
    r"(?:^test_.*\.py$|_test\.(?:py|go|rs)$|\.(?:test|spec)\.(?:[cm]?[jt]sx?)$)",
    re.I,
)
TEST_DIR_NAMES = frozenset({"tests", "test", "__tests__", "spec", "fixtures"})

IGNORE_RE = re.compile(r"ssd-guard-ignore(?:\s*:\s*([A-Z0-9,\s]+))?", re.I)

SQL_WRITE_RE = re.compile(
    r"\b(?:INSERT\s+(?:OR\s+\w+\s+)?INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM|REPLACE\s+INTO)\b",
    re.I,
)
SQL_VACUUM_RE = re.compile(r"\bVACUUM\b", re.I)
WAL_MODE_RE = re.compile(r"journal_mode\s*=\s*['\"]?wal\b", re.I)
DAEMON_MARKER_RE = re.compile(
    r"\b(?:serve_forever|app\.run|uvicorn\.run|run_forever|BaseHTTPRequestHandler|"
    r"HTTPServer|ThreadingHTTPServer|Flask\s*\(|FastAPI\s*\(|schedule\.run_pending)\b"
)

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}


def _line_is_ignored(lines: list[str], lineno: int, rule_id: str) -> bool:
    """Check inline or previous-line `ssd-guard-ignore` directive."""
    for idx in (lineno - 1, lineno - 2):
        if 0 <= idx < len(lines):
            m = IGNORE_RE.search(lines[idx])
            if not m:
                continue
            scoped = m.group(1)
            if not scoped:
                return True
            allowed = {tok.strip().upper() for tok in scoped.split(",") if tok.strip()}
            if rule_id.upper() in allowed:
                return True
    return False


def _make_finding(
    path: Path,
    lineno: int,
    rule_id: str,
    severity: str,
    message: str,
    remediation: str,
    lines: list[str],
) -> dict[str, Any]:
    snippet = ""
    if 1 <= lineno <= len(lines):
        snippet = lines[lineno - 1].strip()[:140]
    return {
        "file": str(path),
        "line": lineno,
        "rule": rule_id,
        "severity": severity,
        "message": message,
        "remediation": remediation,
        "snippet": snippet,
    }


# --- Python AST Analyzer ---
def _extract_names(node: ast.AST | None) -> set[str]:
    if node is None:
        return set()
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _call_attr_chain(node: ast.Call) -> list[str]:
    parts: list[str] = []
    cur: ast.AST = node.func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
    parts.reverse()
    return parts


def _string_literal(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(
            v.value for v in node.values if isinstance(v, ast.Constant) and isinstance(v.value, str)
        )
    return None


def _is_write_open_mode(call: ast.Call) -> bool:
    """True if `open(path, mode)` or `Path.open(mode)` opens for truncation/write ('w*')."""
    chain = _call_attr_chain(call)
    if not chain:
        return False
    if chain[-1] != "open":
        return False
    mode_arg: ast.AST | None = None
    if chain == ["open"] or (len(chain) == 2 and chain[1] == "open" and chain[0] in ("io", "builtins")):
        if len(call.args) >= 2:
            mode_arg = call.args[1]
    elif chain[-1] == "open":
        if len(call.args) >= 1:
            mode_arg = call.args[0]
    for kw in call.keywords:
        if kw.arg == "mode":
            mode_arg = kw.value
            break
    mode_str = _string_literal(mode_arg)
    if not mode_str:
        return False
    # Truncating write mode ('w', 'wb', 'wt', 'w+'), NOT append ('a') or exclusive ('x')
    return "w" in mode_str and "a" not in mode_str and "x" not in mode_str


def _is_infinite_or_daemon_while(node: ast.While) -> bool:
    test = node.test
    if isinstance(test, ast.Constant) and bool(test.value) is True:
        return True
    if isinstance(test, ast.Name) and test.id.lower() in {"running", "active", "alive", "keep_running"}:
        return True
    return False


class _PythonSsdVisitor(ast.NodeVisitor):
    def __init__(self, path: Path, source: str, lines: list[str]) -> None:
        self.path = path
        self.source = source
        self.lines = lines
        self.findings: list[dict[str, Any]] = []
        self.loop_stack: list[dict[str, Any]] = []
        self.sqlite_connect_lines: list[int] = []
        self.has_sqlite_writes = False
        self.has_wal_pragma = bool(WAL_MODE_RE.search(source))
        self.has_rotating_handler = False
        self.file_handler_lines: list[int] = []
        self.has_daemon_loop = bool(DAEMON_MARKER_RE.search(source))
        self.sqlite_autocommit_conns: set[str] = set()
        self.sqlite_var_names: set[str] = set()

    def _add(
        self, lineno: int, rule_id: str, severity: str, message: str, remediation: str
    ) -> None:
        if _line_is_ignored(self.lines, lineno, rule_id):
            return
        self.findings.append(
            _make_finding(
                self.path, lineno, rule_id, severity, message, remediation, self.lines
            )
        )

    def _in_loop(self) -> bool:
        return bool(self.loop_stack)

    def _current_loop_vars(self) -> set[str]:
        out: set[str] = set()
        for ctx in self.loop_stack:
            out.update(ctx["loop_vars"])
        return out

    def _in_while_loop(self) -> bool:
        return any(ctx["is_while"] for ctx in self.loop_stack)

    def _enter_loop(self, node: ast.AST, loop_vars: set[str], is_while: bool) -> None:
        self.loop_stack.append({"loop_vars": loop_vars, "is_while": is_while})
        self.generic_visit(node)
        self.loop_stack.pop()

    def visit_For(self, node: ast.For) -> None:
        self._enter_loop(node, _extract_names(node.target), is_while=False)

    def visit_AsyncFor(self, node: ast.AsyncFor) -> None:
        self._enter_loop(node, _extract_names(node.target), is_while=False)

    def visit_While(self, node: ast.While) -> None:
        if _is_infinite_or_daemon_while(node):
            self.has_daemon_loop = True
        self._enter_loop(node, set(), is_while=True)

    # Do not propagate outer loop context into nested `def`/`class` definitions
    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        saved = self.loop_stack
        self.loop_stack = []
        self.generic_visit(node)
        self.loop_stack = saved

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        saved = self.loop_stack
        self.loop_stack = []
        self.generic_visit(node)
        self.loop_stack = saved

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        saved = self.loop_stack
        self.loop_stack = []
        self.generic_visit(node)
        self.loop_stack = saved

    def visit_Assign(self, node: ast.Assign) -> None:
        if self._in_loop():
            # Propagate loop-derived variable names (e.g. `target = out / f"{item}.json"`)
            val_names = _extract_names(node.value)
            if val_names & self._current_loop_vars():
                for t in node.targets:
                    self.loop_stack[-1]["loop_vars"].update(_extract_names(t))
        if isinstance(node.value, ast.Call):
            chain = _call_attr_chain(node.value)
            if chain and chain[-1] == "connect" and (
                len(chain) == 1 or "sqlite" in chain[0].lower()
            ):
                targets = set()
                for t in node.targets:
                    targets.update(_extract_names(t))
                self.sqlite_var_names.update(targets)
                for kw in node.value.keywords:
                    if (
                        kw.arg == "isolation_level"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is None
                    ):
                        self.sqlite_autocommit_conns.update(targets)
        self.generic_visit(node)

    def visit_With(self, node: ast.With) -> None:
        if self._in_loop():
            for item in node.items:
                ctx = item.context_expr
                if isinstance(ctx, ast.Name) and (
                    ctx.id in self.sqlite_var_names
                    or ctx.id.lower() in {"conn", "db", "db_conn", "sqlite_conn"}
                ):
                    self._add(
                        node.lineno,
                        "SSD002",
                        "high",
                        f"SQLite transaction context `with {ctx.id}:` inside a loop commits once per iteration.",
                        "Move `with conn:` outside the loop (or buffer rows and batch-commit via `executemany`).",
                    )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        chain = _call_attr_chain(node)
        lname = chain[-1] if chain else ""
        full = ".".join(chain)

        # Track logging handlers
        if lname in ("RotatingFileHandler", "TimedRotatingFileHandler"):
            self.has_rotating_handler = True
        elif lname == "FileHandler":
            self.file_handler_lines.append(node.lineno)

        # Track SQLite connections (persistent, non-:memory:)
        if lname == "connect" and (
            (len(chain) >= 2 and "sqlite" in chain[0].lower())
            or (len(chain) == 1 and "sqlite3" in self.source)
        ):
            target_str = _string_literal(node.args[0]) if node.args else None
            if target_str != ":memory:":
                self.sqlite_connect_lines.append(node.lineno)
                if self._in_loop():
                    self._add(
                        node.lineno,
                        "SSD002",
                        "high",
                        "Opening a SQLite connection inside a loop forces repeated commits and journal churn.",
                        "Open one connection outside the loop and batch writes in a transaction.",
                    )

        # Track SQLite queries & VACUUM
        if lname in ("execute", "executescript"):
            sql_text = _string_literal(node.args[0]) if node.args else None
            if sql_text:
                if SQL_WRITE_RE.search(sql_text):
                    self.has_sqlite_writes = True
                    # Autocommit connection executing SQL writes inside a loop
                    if (
                        self._in_loop()
                        and chain
                        and chain[0] in self.sqlite_autocommit_conns
                    ):
                        self._add(
                            node.lineno,
                            "SSD002",
                            "high",
                            f"SQLite write on autocommit connection `{chain[0]}` inside a loop commits every iteration.",
                            "Wrap batched inserts in explicit `BEGIN` / `COMMIT` or use `executemany` on a flush interval.",
                        )
                if SQL_VACUUM_RE.search(sql_text) and self._in_loop():
                    self._add(
                        node.lineno,
                        "SSD003",
                        "high",
                        "SQLite `VACUUM` inside a loop rewrites the entire database file on every iteration.",
                        "Run `VACUUM` only during rare offline maintenance, never inside recurring loops.",
                    )

        if self._in_loop():
            loop_vars = self._current_loop_vars()
            in_while = self._in_while_loop()

            # SSD001: Path.write_text / Path.write_bytes inside a loop
            if lname in ("write_text", "write_bytes") and isinstance(node.func, ast.Attribute):
                target_names = _extract_names(node.func.value)
                # Flag if while-loop OR path expression doesn't depend on a for-loop variable
                if in_while or not (target_names & loop_vars):
                    self._add(
                        node.lineno,
                        "SSD001",
                        "high",
                        f"Full-file overwrite `.{lname}()` to a non-varying path inside a loop (O(T^2) write amplification risk).",
                        "Append incrementally with `open(..., 'a')` (JSONL/log) or debounce snapshots outside the tight loop.",
                    )

            # SSD001: open(..., "w") inside a loop to a non-varying path
            elif _is_write_open_mode(node):
                path_expr: ast.AST | None = None
                if chain == ["open"] or (len(chain) == 2 and chain[1] == "open" and chain[0] in ("io", "builtins")):
                    path_expr = node.args[0] if node.args else None
                elif isinstance(node.func, ast.Attribute):
                    path_expr = node.func.value
                target_names = _extract_names(path_expr)
                if in_while or not (target_names & loop_vars):
                    self._add(
                        node.lineno,
                        "SSD001",
                        "high",
                        "Opening a non-varying file path in truncating write mode (`'w'`) inside a loop.",
                        "Use append mode (`'a'`) for logs/streams, or batch/debounce full-state snapshots.",
                    )

            # SSD002: conn.commit() inside a loop
            elif lname == "commit" and (
                not chain
                or chain[0] in self.sqlite_var_names
                or any(
                    tok in full.lower()
                    for tok in ("conn", "db", "sqlite", "session", "cursor", "tx")
                )
            ):
                self._add(
                    node.lineno,
                    "SSD002",
                    "high",
                    f"Per-iteration `{full}()` inside a loop causes severe SQLite/DB page write amplification (Intel CIP pattern).",
                    "Move `.commit()` outside the loop or flush buffered rows in batches (e.g., every 30-60s or 500+ rows).",
                )

            # SSD004: os.fsync / os.fdatasync inside a loop
            elif lname in ("fsync", "fdatasync"):
                self._add(
                    node.lineno,
                    "SSD004",
                    "high",
                    f"`{full}()` called inside a loop forces synchronous flash flush on every iteration.",
                    "Batch writes in memory and sync once per checkpoint interval instead of per event.",
                )

        self.generic_visit(node)

    def finalize(self) -> list[dict[str, Any]]:
        # SSD003: persistent SQLite DB with writes but no WAL mode
        if self.sqlite_connect_lines and self.has_sqlite_writes and not self.has_wal_pragma:
            self._add(
                self.sqlite_connect_lines[0],
                "SSD003",
                "medium",
                "Persistent SQLite DB performs writes without configuring `PRAGMA journal_mode=WAL`.",
                "For local telemetry/state DBs, enable `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` and batch commits.",
            )

        # SSD005: unrotated FileHandler inside daemon/server script
        if self.file_handler_lines and self.has_daemon_loop and not self.has_rotating_handler:
            self._add(
                self.file_handler_lines[0],
                "SSD005",
                "medium",
                "Unrotated `logging.FileHandler` used in a long-running daemon/server module.",
                "Use `logging.handlers.RotatingFileHandler(maxBytes=..., backupCount=...)` and throttle high-frequency polling logs.",
            )

        return self.findings


def audit_python_file(path: Path, source: str) -> list[dict[str, Any]]:
    lines = source.splitlines()
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(source, filename=str(path))
    except SyntaxError:
        return []
    visitor = _PythonSsdVisitor(path, source, lines)
    visitor.visit(tree)
    return visitor.finalize()


# --- Brace-Language Lightweight Structural Scanner (JS/TS, Go, Rust) ---
_LOOP_OPEN_RE = {
    "js": re.compile(
        r"\b(?:setInterval\s*\(|while\s*\(|for\s*(?:await\s*)?\()",
    ),
    "go": re.compile(r"\bfor\b"),
    "rs": re.compile(r"\b(?:loop\s*\{|while\b|for\b)"),
}

_OVERWRITE_RE = {
    "js": re.compile(
        r"\b(?:(?:fs|fsp|fsPromises)\.)?(?:writeFileSync|writeFile)\s*\(|Bun\.write\s*\("
    ),
    "go": re.compile(r"\b(?:os|ioutil)\.WriteFile\s*\("),
    "rs": re.compile(r"\b(?:std::)?fs::write\s*\("),
}

_FSYNC_RE = {
    "js": re.compile(r"\b(?:fs\.)?(?:fsyncSync|fdatasyncSync|fsync|fdatasync)\s*\("),
    "go": re.compile(r"\.\s*Sync\s*\(\s*\)"),
    "rs": re.compile(r"\.\s*(?:sync_all|sync_data)\s*\(\s*\)"),
}

_SQLITE_OPEN_RE = {
    "js": re.compile(r"\bnew\s+(?:Database|sqlite3\.Database)\s*\(|\bsqlite(?:3)?\.open\s*\("),
    "go": re.compile(r'sql\.Open\s*\(\s*["\'](?:sqlite3?|modernc)'),
    "rs": re.compile(r"Connection::open\s*\("),
}

_SQLITE_LOOP_WRITE_RE = {
    "js": re.compile(
        r"(?:\.run\s*\(|\.exec\s*\().*(?:INSERT|UPDATE|DELETE|REPLACE)|"
        r"\b(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b",
        re.I,
    ),
    "go": re.compile(
        r"\.\s*Exec(?:Context)?\s*\([^)]*(?:INSERT|UPDATE|DELETE|REPLACE)", re.I
    ),
    "rs": re.compile(
        r"\.\s*execute\s*\([^)]*(?:INSERT|UPDATE|DELETE|REPLACE)", re.I
    ),
}

_TX_GUARD_RE = re.compile(
    r"\b(?:transaction\s*\(|BEGIN\s+(?:IMMEDIATE|DEFERRED|TRANSACTION)?|tx\.(?:Exec|execute)|BeginTx|unchecked_transaction)\b",
    re.I,
)


def _strip_line_comment(line: str) -> str:
    """Strip // trailing comment outside quotes for simple brace/code matching."""
    in_q: str | None = None
    i = 0
    while i < len(line):
        ch = line[i]
        if in_q:
            if ch == "\\" and i + 1 < len(line):
                i += 2
                continue
            if ch == in_q:
                in_q = None
        else:
            if ch in ('"', "'", "`"):
                in_q = ch
            elif ch == "/" and i + 1 < len(line) and line[i + 1] == "/":
                return line[:i]
        i += 1
    return line


def audit_brace_language_file(path: Path, source: str, lang: str) -> list[dict[str, Any]]:
    lines = source.splitlines()
    findings: list[dict[str, Any]] = []

    loop_re = _LOOP_OPEN_RE[lang]
    overwrite_re = _OVERWRITE_RE[lang]
    fsync_re = _FSYNC_RE[lang]
    sqlite_open_re = _SQLITE_OPEN_RE[lang]
    sqlite_write_re = _SQLITE_LOOP_WRITE_RE[lang]

    brace_depth = 0
    loop_depths: list[int] = []
    pending_loop = False
    sqlite_open_line: int | None = None
    has_sqlite_writes = bool(SQL_WRITE_RE.search(source))
    has_wal = bool(WAL_MODE_RE.search(source))
    has_tx_in_file = bool(_TX_GUARD_RE.search(source))

    for lineno, raw_line in enumerate(lines, 1):
        code = _strip_line_comment(raw_line)
        if sqlite_open_line is None and sqlite_open_re.search(code) and ":memory:" not in code:
            sqlite_open_line = lineno

        in_loop = bool(loop_depths)

        if loop_re.search(code):
            pending_loop = True

        # Check rules if inside a loop/timer block (or single-line setInterval callback)
        active_loop = in_loop or (pending_loop and "{" in code)
        if active_loop:
            if overwrite_re.search(code) and not _line_is_ignored(lines, lineno, "SSD001"):
                findings.append(
                    _make_finding(
                        path,
                        lineno,
                        "SSD001",
                        "high",
                        "Full-file overwrite API called inside a loop or recurring timer.",
                        "Switch to append-only logging (`O_APPEND` / `appendFile`) or debounce state snapshots outside the hot loop.",
                        lines,
                    )
                )
            if fsync_re.search(code) and not _line_is_ignored(lines, lineno, "SSD004"):
                findings.append(
                    _make_finding(
                        path,
                        lineno,
                        "SSD004",
                        "high",
                        "Synchronous disk `fsync`/`Sync` called inside a loop or timer.",
                        "Buffer writes and sync once per batch/checkpoint interval.",
                        lines,
                    )
                )
            if SQL_VACUUM_RE.search(code) and not _line_is_ignored(lines, lineno, "SSD003"):
                findings.append(
                    _make_finding(
                        path,
                        lineno,
                        "SSD003",
                        "high",
                        "SQLite `VACUUM` executed inside a loop or timer rewrites the entire DB file.",
                        "Run `VACUUM` only during infrequent manual maintenance.",
                        lines,
                    )
                )
            if (
                sqlite_open_line is not None
                and not has_tx_in_file
                and sqlite_write_re.search(code)
                and not _line_is_ignored(lines, lineno, "SSD002")
            ):
                findings.append(
                    _make_finding(
                        path,
                        lineno,
                        "SSD002",
                        "high",
                        "Unbatched SQLite write inside a loop or timer without an explicit transaction.",
                        "Wrap writes in an explicit transaction (`BEGIN`/`COMMIT` or `db.transaction(...)`) and flush on a batch/timer cadence.",
                        lines,
                    )
                )

        # Update brace nesting
        opens = code.count("{")
        closes = code.count("}")
        if pending_loop and opens > 0:
            loop_depths.append(brace_depth + 1)
            pending_loop = False
        brace_depth = max(0, brace_depth + opens - closes)
        while loop_depths and brace_depth < loop_depths[-1]:
            loop_depths.pop()

    if (
        sqlite_open_line is not None
        and has_sqlite_writes
        and not has_wal
        and not _line_is_ignored(lines, sqlite_open_line, "SSD003")
    ):
        findings.append(
            _make_finding(
                path,
                sqlite_open_line,
                "SSD003",
                "medium",
                "Persistent SQLite DB performs writes without configuring `PRAGMA journal_mode=WAL`.",
                "Enable `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` and batch commits for local telemetry/state DBs.",
                lines,
            )
        )

    return findings


def audit_file(path: Path) -> list[dict[str, Any]]:
    ext = path.suffix.lower()
    if ext not in ALL_EXTS:
        return []
    try:
        # Skip huge generated/minified bundles (> 2 MB)
        if path.stat().st_size > 2 * 1024 * 1024:
            return []
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []

    if ext in PY_EXTS:
        return audit_python_file(path, source)
    if ext in JS_EXTS:
        return audit_brace_language_file(path, source, "js")
    if ext in GO_EXTS:
        return audit_brace_language_file(path, source, "go")
    if ext in RS_EXTS:
        return audit_brace_language_file(path, source, "rs")
    return []


def collect_source_files(
    targets: list[Path], include_tests: bool = False
) -> list[Path]:
    files: list[Path] = []
    seen: set[Path] = set()
    for t in targets:
        if t.is_file():
            rt = t.resolve()
            if rt not in seen:
                seen.add(rt)
                files.append(rt)
            continue
        if not t.is_dir():
            continue
        for root, dirs, filenames in os.walk(t):
            # Skip any custom-named Python virtualenv (contains pyvenv.cfg)
            if "pyvenv.cfg" in filenames:
                dirs[:] = []
                continue
            dirs[:] = [
                d
                for d in dirs
                if d not in SKIP_DIRS
                and (include_tests or d.lower() not in TEST_DIR_NAMES)
                and not (Path(root) / d / "pyvenv.cfg").is_file()
            ]
            for fname in filenames:
                p = Path(root) / fname
                if p.suffix.lower() not in ALL_EXTS:
                    continue
                if fname.lower().endswith(".min.js"):
                    continue
                if not include_tests and TEST_FILE_RE.match(fname):
                    continue
                rp = p.resolve()
                if rp not in seen:
                    seen.add(rp)
                    files.append(rp)
    files.sort()
    return files


def get_git_changed_lines(
    repo_dir: Path, staged: bool = False, diff_ref: str | None = None
) -> dict[Path, set[int]]:
    """Return mapping of resolved file path -> set of added/modified 1-based line numbers."""
    cmd = ["git", "-C", str(repo_dir), "diff", "--unified=0", "--no-color"]
    if staged:
        cmd.append("--cached")
    elif diff_ref:
        cmd.append(diff_ref)
    res = subprocess.run(cmd, capture_output=True, text=True, timeout=15, check=False)
    if res.returncode != 0:
        return {}

    changed: dict[Path, set[int]] = {}
    cur_file: Path | None = None
    hunk_re = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,(\d+))? @@")
    for line in (res.stdout or "").splitlines():
        if line.startswith("+++ b/"):
            rel = line[6:].strip()
            cur_file = (repo_dir / rel).resolve()
            changed.setdefault(cur_file, set())
        elif line.startswith("@@ ") and cur_file is not None:
            m = hunk_re.match(line)
            if m:
                start = int(m.group(1))
                count = int(m.group(2)) if m.group(2) is not None else 1
                if count > 0:
                    changed[cur_file].update(range(start, start + count))
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Static code auditor catching SSD write-amplification anti-patterns (SSD001-SSD005)."
    )
    parser.add_argument(
        "paths",
        nargs="*",
        default=["."],
        help="Files or directories to audit (default: current directory).",
    )
    parser.add_argument(
        "--include-tests",
        action="store_true",
        help="Include test files/directories when scanning directories.",
    )
    parser.add_argument(
        "--staged",
        action="store_true",
        help="Audit only git-staged added/modified lines.",
    )
    parser.add_argument(
        "--diff",
        nargs="?",
        const="HEAD",
        default=None,
        help="Audit only lines modified vs git ref (default when flag given: HEAD).",
    )
    parser.add_argument(
        "--min-severity",
        choices=("low", "medium", "high"),
        default="medium",
        help="Minimum severity to report (default: medium).",
    )
    parser.add_argument(
        "--fail-on",
        choices=("never", "high", "medium"),
        default="never",
        help="Exit with code 1 if findings at or above this severity exist (default: never).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args()

    changed_map: dict[Path, set[int]] | None = None
    if args.staged or args.diff is not None:
        base_dir = Path(args.paths[0]).resolve()
        if base_dir.is_file():
            base_dir = base_dir.parent
        changed_map = get_git_changed_lines(base_dir, staged=args.staged, diff_ref=args.diff)
        files = [p for p in sorted(changed_map.keys()) if p.is_file() and p.suffix.lower() in ALL_EXTS]
    else:
        targets = [Path(p) for p in args.paths]
        files = collect_source_files(targets, include_tests=args.include_tests)

    min_rank = SEVERITY_ORDER[args.min_severity]
    all_findings: list[dict[str, Any]] = []
    for fpath in files:
        file_findings = audit_file(fpath)
        if changed_map is not None:
            touched = changed_map.get(fpath, set())
            file_findings = [
                f
                for f in file_findings
                if f["line"] in touched or (f["rule"] == "SSD003" and bool(touched))
            ]
        for f in file_findings:
            if SEVERITY_ORDER.get(f["severity"], 0) >= min_rank:
                all_findings.append(f)

    high_count = sum(1 for f in all_findings if f["severity"] == "high")
    med_count = sum(1 for f in all_findings if f["severity"] == "medium")

    report = {
        "files_scanned": len(files),
        "summary": {
            "total_findings": len(all_findings),
            "high": high_count,
            "medium": med_count,
        },
        "findings": all_findings,
    }

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print("=== Antigravity SSD Guard — Static Code Audit ===")
        print(
            f"Scanned {len(files)} file(s) | Findings: {len(all_findings)} "
            f"(HIGH: {high_count}, MEDIUM: {med_count})"
        )
        if not all_findings:
            print("No SSD write-amplification anti-patterns detected.")
        for f in all_findings:
            print(
                f"\n[{f['severity'].upper()}] {f['rule']}  {f['file']}:{f['line']}"
            )
            print(f"  Issue: {f['message']}")
            if f["snippet"]:
                print(f"  Code:  {f['snippet']}")
            print(f"  Fix:   {f['remediation']}")

    if args.fail_on == "high" and high_count > 0:
        return 1
    if args.fail_on == "medium" and (high_count > 0 or med_count > 0):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
