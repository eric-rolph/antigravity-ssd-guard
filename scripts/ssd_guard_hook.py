#!/usr/bin/env python3
"""Antigravity SSD Guard lifecycle hook (SessionStart | PreInvocation | PreToolUse).

Mitigates Antigravity's LogProgress full-buffer task-log rewrite bug (O(T^2) SSD
write amplification) with zero disk writes on the healthy fast path:

- PreToolUse (run_command):
    Blocks high-confidence SSD write-amplification traps before execution:
      1. Unredirected daemon commands (IsDaemon=true)
      2. Unredirected intentional background tasks (WaitMsBeforeAsync <= 1000)
      3. Unbounded recursive text searches (rg, grep -r, git grep, findstr /s,
         recursive Select-String) lacking byte/column caps or file redirection
- PreInvocation:
    Sub-millisecond check of the current conversation's .system_generated/tasks/
    for actively growing task-*.log files >= 2 MB; injects a debounced alert
    with projected GB/hr SSD wear (zero disk writes when clean).
- SessionStart:
    Fast (~60 ms) cross-conversation check across ~/.gemini/antigravity*/brain
    for any currently active task-*.log >= 2 MB modified in the last 120s.

Strict camelCase protojson contracts; fails open on unexpected errors.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import sys
import time
from typing import Any

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
SAFE_RUN_SCRIPT = (
    PLUGIN_ROOT / "skills" / "ssd-guard" / "scripts" / "ssd_safe_run.py"
)

# Thresholds for live active task-log bloat watchdog
WARN_BYTES = 2 * 1024 * 1024  # 2 MB -> ~7 GB/hr if rewritten every second
ACTIVE_WINDOW_CURRENT_SEC = 180.0
ACTIVE_WINDOW_GLOBAL_SEC = 120.0
SESSION_SCAN_BUDGET_SEC = 1.5

SIZE_BUCKETS_MB = (2, 5, 10, 25, 50, 100, 250, 500, 1024)

# Explicit escape hatch / own tooling exemptions
GUARD_SCRIPT_NAMES = frozenset(
    {
        "ssd_safe_run.py",
        "ssd_audit.py",
        "ssd_patch_check.py",
        "ssd_code_audit.py",
        "ssd_io_bench.py",
        "ssd_system_scan.py",
    }
)
COMMENT_ESCAPE_RE = re.compile(r"(?:^|\s)#\s*ssd-guard-ok\b", re.I)
ENV_BYPASS_ASSIGN_RE = re.compile(
    r"^(?:(?:export|set)\s+)?(?:\$env:)?SSD_GUARD_BYPASS\s*=\s*1(?:\s|$)",
    re.I,
)
ENV_BYPASS_PREFIX_RE = re.compile(
    r"^(?:\$env:)?SSD_GUARD_BYPASS\s*=\s*1\s+",
    re.I,
)
BENIGN_SETUP_CMD_RE = re.compile(
    r"^(?:cd|chdir|pushd|popd|Set-Location|sl|Push-Location|Pop-Location)(?:\s|$)|"
    r"^(?:export|unset)\s+[A-Za-z_][A-Za-z0-9_]*(?:=.*)?$|"
    r"^(?:set\s+)?[A-Za-z_][A-Za-z0-9_]*=[^\s|;&]*$|"
    r"^\$env:[A-Za-z_][A-Za-z0-9_]*\s*=",
    re.I,
)

# --- Output redirection detection ---
# PowerShell all-stream (*> / *>>) and bash all-stream (&> / &>>) redirects
ALL_STREAM_REDIRECT_RE = re.compile(
    r"(?:^|(?<![|<>=]))(?:\*|&)>>?\s*(?!&[12]\b)(?:\"[^\"]*\"|'[^']*'|[^\s|;&<>]+)",
    re.I,
)

# Stdout redirect to file or null (excluding ->, =>, >=, <=, <>, 2>, >&1, >&2)
STDOUT_FILE_REDIRECT_RE = re.compile(
    r"(?<![-<>=2\*&])(?:(?<!\w)1)?>>?\s*(?!&[12]\b)"
    r"(?:\"[^\"]*\"|'[^']*'|\$null|/dev/null|NUL\b|[^\s|;&<>\"']+)",
    re.I,
)

# Stderr file redirect (2> file, 2>> file, excluding 2>&1 / 2>&2)
STDERR_FILE_REDIRECT_RE = re.compile(
    r"(?<![\w-])2>>?\s*(?!&[12]\b)"
    r"(?:\"[^\"]*\"|'[^']*'|\$null|/dev/null|NUL\b|[^\s|;&<>\"']+)",
    re.I,
)

# Stderr merge into stdout (2>&1, *>&1)
STDERR_MERGE_RE = re.compile(r"(?:(?<![\w-])2>&1|\*>&1)(?=\s|[|;&]|$)", re.I)

# Combined left-to-right redirection scanner for POSIX/cmd/pwsh fd order
REDIR_TOKEN_RE = re.compile(
    r"(?P<all>(?:^|(?<![|<>=]))(?:\*|&)>>?\s*(?!&[12]\b)(?:\"[^\"]*\"|'[^']*'|[^\s|;&<>]+))|"
    r"(?P<err_merge>(?:(?<![\w-])2>&1|\*>&1)(?=\s|[|;&]|$))|"
    r"(?P<err_file>(?<![\w-])2>>?\s*(?!&[12]\b)(?:\"[^\"]*\"|'[^']*'|\$null|/dev/null|NUL\b|[^\s|;&<>\"']+))|"
    r"(?P<out_file>(?<![-<>=2\*&])(?:(?<!\w)1)?>>?\s*(?!&[12]\b)(?:\"[^\"]*\"|'[^']*'|\$null|/dev/null|NUL\b|[^\s|;&<>\"']+))",
    re.I,
)

# Stderr redirection or merge (2>&1, 2> file, 2>> file, *>&1, *>, &>, -RedirectStandardError)
STDERR_REDIRECT_RE = re.compile(
    r"(?:2>&1|2>>?\s*(?:\"[^\"]*\"|'[^']*'|\$null|/dev/null|NUL\b|[^\s|;&<>]+)|"
    r"\*>&1|(?:\*|&)>>?\s*\S+|-RedirectStandardError\b)",
    re.I,
)

# PowerShell file/null cmdlets capturing stdout
PWSH_STDOUT_SINK_RE = re.compile(
    r"\|\s*(?:Out-File|Out-Null|Set-Content|Add-Content)\b",
    re.I,
)
PWSH_SINK_STAGE_RE = re.compile(
    r"^(?:Out-File|Out-Null|Set-Content|Add-Content)\b",
    re.I,
)

# Detached Start-Process (safe unless -NoNewWindow without -RedirectStandardOutput/-RedirectStandardError)
START_PROCESS_RE = re.compile(r"^(?:&\s*)?(?:Start-Process|saps)\b", re.I)
START_PROCESS_NO_NEW_WINDOW_RE = re.compile(r"-NoNewWindow\b", re.I)
START_PROCESS_REDIR_OUT_RE = re.compile(r"-RedirectStandardOutput\b", re.I)
START_PROCESS_REDIR_ERR_RE = re.compile(r"-RedirectStandardError\b", re.I)

# --- Byte / column bounding detection for searches ---
BYTE_OR_COL_CAP_MASKED_RE = re.compile(
    r"(?:\|\s*(?:head|tail)\s+(?:-[a-zA-Z]*c|--bytes(?:=|\s+))|"
    r"\|\s*cut\s+(?:-[a-zA-Z]*[cb]|--(?:characters|bytes))|"
    r"\|\s*fold\b|"
    r"\|\s*dd\b[^\n;&|]*\bcount=|"
    r"\|\s*(?:Measure-Object|Group-Object)\b|"
    r"\|\s*Select-Object\b[^\n;&|]*\bPath\b(?![^\n;&|]*\bLine\b))",
    re.I,
)

# PowerShell pipeline truncation (applied strictly on masked text)
PWSH_LINE_TRUNC_RE = re.compile(
    r"\|\s*(?:ForEach-Object|foreach|%)\s*\{[^}]*(?:\.Substring\s*\(|\[0\.\.\d+\])",
    re.I | re.S,
)
PWSH_FOREACH_STAGE_RE = re.compile(
    r"\|\s*(?:ForEach-Object|foreach|%)\s*\{",
    re.I,
)

LINE_COUNT_ONLY_CAP_RE = re.compile(
    r"(?:\|\s*head\s+(?:-n\s*\d+|-\d+\b)|"
    r"\|\s*(?:Select-Object|select)\s+[^\n;&|]*-(?:First|Last)\s+\d+)",
    re.I,
)

# --- Command-boundary search matchers ---
RG_CMD_RE = re.compile(r"^(?:rg(?:\.exe)?)\b(.*)$", re.I)
GREP_CMD_RE = re.compile(r"^(?:(?:e|f)?grep(?:\.exe)?)\b(.*)$", re.I)
GIT_GREP_CMD_RE = re.compile(
    r"^git(?:\.exe)?\s+(?:-[^\s;&|]+\s+(?:[^\s;&|-][^\s;&|]*\s+)?)*grep\b(.*)$",
    re.I,
)
FINDSTR_CMD_RE = re.compile(r"^findstr(?:\.exe)?\b(.*)$", re.I)
SELECT_STRING_CMD_RE = re.compile(r"^(?:Select-String|sls)\b(.*)$", re.I)

PWSH_RECURSE_RE = re.compile(
    r"(?:(?:Get-ChildItem|gci|ls|dir)\b[^\n;&|]*-(?:Recurse|rec(?:u(?:rse?)?)?|r|s)\b|"
    r"-Path\s+[^\n;&|]*\*\*)",
    re.I,
)

_WIN_DRIVE_OR_UNC_RE = re.compile(r"^(?:[A-Za-z]:(?:$|\\)|\\\\|\.\.?\\)")
_SIMPLE_DIR_BACKSLASH_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
_BOUNDARY_AFTER_QUOTE = frozenset((" ", "\t", "\r", "\n", "|", "&", ";", ">", "<"))


def _has_unpaired_double_quote_after(cmd: str, start: int) -> bool:
    """Return True if cmd[start:] contains an unpaired unescaped double quote."""
    i = start
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if ch == "'":
            i += 1
            while i < n:
                if cmd[i] == "'" and i + 1 < n and cmd[i + 1] == "'":
                    i += 2
                    continue
                if cmd[i] == "'":
                    i += 1
                    break
                i += 1
        elif ch == '"':
            qstart = i
            i += 1
            closed = False
            while i < n:
                if cmd[i] == "`" and i + 1 < n:
                    i += 2
                    continue
                if cmd[i] == "\\":
                    if i + 1 < n and cmd[i + 1] == '"':
                        inner = cmd[qstart + 1 : i]
                        after = i + 2
                        if _WIN_DRIVE_OR_UNC_RE.match(inner) and (
                            after == n or cmd[after] in _BOUNDARY_AFTER_QUOTE
                        ):
                            closed = True
                            i += 2
                            break
                        i += 2
                        continue
                    if i + 1 < n:
                        i += 2
                        continue
                if cmd[i] == '"':
                    closed = True
                    i += 1
                    break
                i += 1
            if not closed:
                return True
        else:
            i += 1
    return False


def _is_windows_path_closing_quote(
    cmd: str,
    quote_start: int,
    backslash_idx: int,
    had_escaped_quote: bool,
) -> bool:
    """Detect whether `\"` is a Windows path ending in `\\` rather than escaped quote."""
    if had_escaped_quote:
        return False
    after_idx = backslash_idx + 2
    n = len(cmd)
    if after_idx < n and cmd[after_idx] not in _BOUNDARY_AFTER_QUOTE:
        if cmd[after_idx] != ")" or (after_idx + 1 < n and cmd[after_idx + 1] == '"'):
            return False
    inner = cmd[quote_start + 1 : backslash_idx]
    if _WIN_DRIVE_OR_UNC_RE.match(inner):
        return True
    if "\\" in inner and not inner.startswith('\\"'):
        return not _has_unpaired_double_quote_after(cmd, after_idx)
    if _SIMPLE_DIR_BACKSLASH_RE.match(inner):
        return not _has_unpaired_double_quote_after(cmd, after_idx)
    return False


def _consume_quoted_literal(cmd: str, quote_idx: int) -> int:
    """Advance past a single- or double-quoted literal starting at quote_idx."""
    n = len(cmd)
    q = cmd[quote_idx]
    i = quote_idx + 1
    if q == '"':
        had_escaped_quote = False
        while i < n:
            ch = cmd[i]
            if ch == "`" and i + 1 < n:
                if cmd[i + 1] == '"':
                    had_escaped_quote = True
                i += 2
                continue
            if ch == "\\" and i + 1 < n:
                if cmd[i + 1] == '"':
                    if _is_windows_path_closing_quote(cmd, quote_idx, i, had_escaped_quote):
                        return i + 2
                    had_escaped_quote = True
                    i += 2
                    continue
                i += 2
                continue
            if ch == '"':
                return i + 1
            i += 1
        return n
    while i < n:
        if cmd[i] == "'" and i + 1 < n and cmd[i + 1] == "'":
            i += 2
            continue
        if cmd[i] == "'":
            return i + 1
        i += 1
    return n


def _consume_here_string(cmd: str, at_idx: int) -> int | None:
    """If cmd[at_idx:] opens a PowerShell here-string (@' or @\"), return end index."""
    n = len(cmd)
    if at_idx + 2 >= n or cmd[at_idx] != "@" or cmd[at_idx + 1] not in ("'", '"'):
        return None
    q = cmd[at_idx + 1]
    j = at_idx + 2
    while j < n and cmd[j] in (" ", "\t"):
        j += 1
    if j >= n or cmd[j] not in ("\r", "\n"):
        return None
    if cmd[j] == "\r" and j + 1 < n and cmd[j + 1] == "\n":
        j += 2
    else:
        j += 1
    close_seq = q + "@"
    # In PowerShell, closing '@ / "@ must appear at column 0
    while j < n:
        if cmd.startswith(close_seq, j):
            return j + 2
        nl = cmd.find("\n", j)
        if nl == -1:
            return n
        j = nl + 1
    return n


def _mask_quoted_strings(cmd: str) -> str:
    """Replace content inside quotes and PowerShell here-strings with placeholders.

    Prevents characters like `>`, `|`, `;`, or command names inside search
    patterns, `python -c "..."` literals, or `@'...'@` / `@"..."@` here-strings
    from fooling shell parsing, while preserving quoted redirect targets (`> ""`)
    and unquoted operators.
    """
    out: list[str] = []
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if ch == "@":
            hs_end = _consume_here_string(cmd, i)
            if hs_end is not None:
                q = cmd[i + 1]
                out.append(f"@{q}{q}@")
                i = hs_end
                continue
        if ch in ('"', "'"):
            end = _consume_quoted_literal(cmd, i)
            out.append(ch)
            if end > i + 1 and cmd[end - 1] == ch:
                out.append(ch)
            i = end
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _depth0_view(masked_seg: str) -> str:
    """Replace nested `(...)` / `{...}` bodies in a masked string with `()` / `{}`."""
    out: list[str] = []
    i = 0
    n = len(masked_seg)
    depth = 0
    while i < n:
        ch = masked_seg[i]
        if ch == "@":
            hs_end = _consume_here_string(masked_seg, i)
            if hs_end is not None:
                if depth == 0:
                    out.append(masked_seg[i:hs_end])
                i = hs_end
                continue
        if ch in ('"', "'"):
            end = _consume_quoted_literal(masked_seg, i)
            if depth == 0:
                out.append(masked_seg[i:end])
            i = end
            continue
        if ch in ("(", "{"):
            if depth == 0:
                out.append(ch)
            depth += 1
        elif ch in (")", "}"):
            if depth > 0:
                depth -= 1
                if depth == 0:
                    out.append(ch)
            else:
                out.append(ch)
        elif depth == 0:
            out.append(ch)
        i += 1
    return "".join(out)


def _unwrap_outer_group(seg: str) -> str | None:
    """If seg is a bare `(...)`, `{...}`, or `& {...}` group with no trailing ops, unwrap it."""
    s = seg.strip()
    if s.startswith("&"):
        rest = s[1:].strip()
        if rest.startswith("{"):
            s = rest
    if not s or s[0] not in ("(", "{"):
        return None
    open_ch = s[0]
    close_ch = ")" if open_ch == "(" else "}"
    i = 0
    n = len(s)
    depth = 0
    while i < n:
        ch = s[i]
        if ch == "@":
            hs_end = _consume_here_string(s, i)
            if hs_end is not None:
                i = hs_end
                continue
        if ch in ('"', "'"):
            i = _consume_quoted_literal(s, i)
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                if i == n - 1:
                    return s[1:-1].strip()
                return None
        i += 1
    return None


def _split_top_level_segments_raw(cmd: str) -> list[str]:
    """Split raw command into top-level segments on &&, ||, ;, newline, or standalone &."""
    raw_segs: list[str] = []
    start = 0
    i = 0
    n = len(cmd)
    depth = 0
    while i < n:
        ch = cmd[i]
        if ch == "@":
            hs_end = _consume_here_string(cmd, i)
            if hs_end is not None:
                i = hs_end
                continue
        if ch in ('"', "'"):
            i = _consume_quoted_literal(cmd, i)
            continue
        if ch in ("(", "{"):
            depth += 1
            i += 1
            continue
        if ch in (")", "}"):
            if depth > 0:
                depth -= 1
            i += 1
            continue
        if depth == 0:
            if cmd[i : i + 2] in ("&&", "||"):
                piece = cmd[start:i].strip()
                if piece:
                    raw_segs.append(piece)
                i += 2
                start = i
                continue
            if ch in (";", "\r", "\n"):
                if ch in ("\r", "\n"):
                    before = cmd[start:i].rstrip(" \t")
                    if (before.endswith("|") and not before.endswith("||")) or before.endswith("`"):
                        i += 1
                        continue
                piece = cmd[start:i].strip()
                if piece:
                    raw_segs.append(piece)
                i += 1
                start = i
                continue
            if ch == "&":
                prev_ch = cmd[i - 1] if i > 0 else ""
                next_ch = cmd[i + 1] if i + 1 < n else ""
                before_in_seg = cmd[start:i].strip()
                # Skip redirections (`>&`, `<&`, `&>`, `&>>`) and leading pwsh `&` call op
                if (
                    before_in_seg
                    and prev_ch not in (">", "<", "|")
                    and next_ch != ">"
                ):
                    raw_segs.append(before_in_seg)
                    i += 1
                    start = i
                    continue
        i += 1
    tail = cmd[start:].strip()
    if tail:
        raw_segs.append(tail)

    out: list[str] = []
    for seg in raw_segs:
        inner = _unwrap_outer_group(seg)
        if inner is not None:
            if inner:
                out.extend(_split_top_level_segments_raw(inner))
        else:
            out.append(seg)
    return out


def _split_pipeline_stages(seg: str) -> list[str]:
    """Split a single command segment on top-level `|` or `|&` pipeline operators."""
    stages: list[str] = []
    start = 0
    i = 0
    n = len(seg)
    depth = 0
    while i < n:
        ch = seg[i]
        if ch == "@":
            hs_end = _consume_here_string(seg, i)
            if hs_end is not None:
                i = hs_end
                continue
        if ch in ('"', "'"):
            i = _consume_quoted_literal(seg, i)
            continue
        if ch in ("(", "{"):
            depth += 1
            i += 1
            continue
        if ch in (")", "}"):
            if depth > 0:
                depth -= 1
            i += 1
            continue
        if depth == 0 and ch == "|":
            if i + 1 < n and seg[i + 1] == "|":
                i += 2
                continue
            piece = seg[start:i].strip()
            if piece:
                stages.append(piece)
            i += 2 if (i + 1 < n and seg[i + 1] == "&") else 1
            start = i
            continue
        i += 1
    tail = seg[start:].strip()
    if tail:
        stages.append(tail)
    return stages


def _tokenize_segment_head(raw_seg: str) -> list[str]:
    """Tokenize leading argv words of a shell command segment (quote-aware)."""
    tokens: list[str] = []
    i = 0
    n = len(raw_seg)
    while i < n and len(tokens) < 16:
        while i < n and raw_seg[i].isspace():
            i += 1
        if i >= n:
            break
        buf: list[str] = []
        while i < n and not raw_seg[i].isspace():
            ch = raw_seg[i]
            if ch in ('"', "'"):
                end = _consume_quoted_literal(raw_seg, i)
                if end > i + 1 and raw_seg[end - 1] == ch:
                    buf.append(raw_seg[i + 1 : end - 1])
                else:
                    buf.append(raw_seg[i + 1 : end])
                i = end
            else:
                buf.append(ch)
                i += 1
        tok = "".join(buf)
        if tok:
            tokens.append(tok)
    return tokens


def _is_guard_script_segment(raw_seg: str) -> bool:
    """Return True iff raw_seg directly executes one of the ssd-guard scripts."""
    tokens = _tokenize_segment_head(raw_seg)
    if not tokens:
        return False
    idx = 0
    if tokens[idx] == "&":
        idx += 1
    # Skip leading POSIX env assignments or `env` wrapper
    while idx < len(tokens):
        t = tokens[idx]
        if t == "env":
            idx += 1
            while idx < len(tokens) and (
                tokens[idx].startswith("-") or "=" in tokens[idx]
            ):
                if tokens[idx] in ("-u", "--unset") and idx + 1 < len(tokens):
                    idx += 2
                else:
                    idx += 1
            continue
        if re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", t):
            idx += 1
            continue
        break
    if idx >= len(tokens):
        return False

    tok0 = tokens[idx]
    base0 = tok0.replace("\\", "/").rsplit("/", 1)[-1].lower()
    if base0 in GUARD_SCRIPT_NAMES:
        return True

    # Support `uv run [python] <guard_script.py>`
    if base0 in ("uv", "uv.exe") and idx + 1 < len(tokens) and tokens[idx + 1] == "run":
        idx += 2
        while idx < len(tokens) and tokens[idx].startswith("-"):
            if tokens[idx] in ("--with", "--python", "-p") and idx + 1 < len(tokens):
                idx += 2
            else:
                idx += 1
        if idx >= len(tokens):
            return False
        tok0 = tokens[idx]
        base0 = tok0.replace("\\", "/").rsplit("/", 1)[-1].lower()
        if base0 in GUARD_SCRIPT_NAMES:
            return True

    # Check Python interpreter (`python`, `python3`, `python3.13`, `py`, etc.)
    is_py_launcher = base0 in ("py", "py.exe")
    is_python = bool(
        re.match(r"^python(?:\d+(?:\.\d+)?)?(?:\.exe)?$", base0, re.I)
    ) or is_py_launcher
    if not is_python:
        return False

    idx += 1
    if is_py_launcher and idx < len(tokens) and re.match(r"^-\d+(?:\.\d+)?$", tokens[idx]):
        idx += 1

    while idx < len(tokens):
        flag = tokens[idx]
        if flag == "--":
            idx += 1
            break
        if not flag.startswith("-"):
            break
        if flag in ("-c", "-m") or (
            not flag.startswith("--") and any(c in flag[1:] for c in ("c", "m"))
        ):
            return False
        if flag in ("-W", "-X", "--check-hash-based-pycs"):
            idx += 2
        else:
            idx += 1

    if idx >= len(tokens):
        return False
    script_base = tokens[idx].replace("\\", "/").rsplit("/", 1)[-1].lower()
    return script_base in GUARD_SCRIPT_NAMES


def _stage_has_stdout_sink(masked_stage: str) -> bool:
    d0 = _depth0_view(masked_stage)
    if START_PROCESS_RE.match(d0.strip()):
        return bool(
            START_PROCESS_REDIR_OUT_RE.search(d0)
            or not START_PROCESS_NO_NEW_WINDOW_RE.search(d0)
        )
    return bool(ALL_STREAM_REDIRECT_RE.search(d0) or STDOUT_FILE_REDIRECT_RE.search(d0))


def _seg_has_stdout_sink(masked_seg: str) -> bool:
    """True if this single segment/pipeline redirects stdout to a file/null sink."""
    d0 = _depth0_view(masked_seg)
    if PWSH_STDOUT_SINK_RE.search(d0):
        return True
    stages = _split_pipeline_stages(masked_seg)
    if not stages:
        return False
    if _stage_has_stdout_sink(stages[-1]):
        return True
    # Check if an earlier stage redirected via Start-Process or explicit `>`
    return any(_stage_has_stdout_sink(st) for st in stages[:-1])


def _stage_eval_redirection(masked_stage: str) -> tuple[bool, bool, bool]:
    """Evaluate left-to-right redirection on a single stage.

    Returns `(stdout_to_file, stderr_to_file, stderr_merged_to_stdout)`.
    """
    d0 = _depth0_view(masked_stage)
    stdout_ok = False
    stderr_ok = False
    stderr_merged = False

    for m in REDIR_TOKEN_RE.finditer(d0):
        kind = m.lastgroup
        if kind == "all":
            stdout_ok = True
            stderr_ok = True
            stderr_merged = False
        elif kind == "out_file":
            stdout_ok = True
        elif kind == "err_file":
            stderr_ok = True
            stderr_merged = False
        elif kind == "err_merge":
            if stdout_ok:
                stderr_ok = True
                stderr_merged = False
            else:
                stderr_ok = False
                stderr_merged = True
    return stdout_ok, stderr_ok, stderr_merged


def _seg_has_full_output_redirection(masked_seg: str) -> bool:
    """True if BOTH stdout and stderr of this segment are redirected away from task-*.log."""
    stages = _split_pipeline_stages(masked_seg)
    if not stages:
        return False

    if len(stages) == 1:
        s0 = _depth0_view(stages[0]).strip()
        if START_PROCESS_RE.match(s0):
            if not START_PROCESS_NO_NEW_WINDOW_RE.search(s0):
                return True
            return bool(
                START_PROCESS_REDIR_OUT_RE.search(s0)
                and START_PROCESS_REDIR_ERR_RE.search(s0)
            )
        out_ok, err_ok, _ = _stage_eval_redirection(stages[0])
        return out_ok and err_ok

    # Multi-stage pipeline: every upstream stage must redirect or merge stderr,
    # and the final stage must capture stdout (and stderr unless pwsh sink cmdlet).
    merged_from_upstream = True
    for st in stages[:-1]:
        _, err_ok, err_merged = _stage_eval_redirection(st)
        if not (err_ok or err_merged):
            return False
        if not err_merged:
            merged_from_upstream = merged_from_upstream and err_ok

    last_d0 = _depth0_view(stages[-1]).strip()
    if PWSH_SINK_STAGE_RE.match(last_d0):
        return True
    last_out, last_err, _ = _stage_eval_redirection(stages[-1])
    return last_out and last_err and merged_from_upstream


def has_stdout_sink(cmd: str) -> bool:
    """True if stdout is redirected to a file/null sink in every command segment."""
    segments = _split_top_level_segments_raw(cmd)
    if not segments:
        return False
    return all(_seg_has_stdout_sink(_mask_quoted_strings(seg)) for seg in segments)


def has_full_output_redirection(cmd: str) -> bool:
    """True if BOTH stdout and stderr are redirected away from task-*.log in every segment."""
    segments = _split_top_level_segments_raw(cmd)
    if not segments:
        return False
    return all(
        _seg_has_full_output_redirection(_mask_quoted_strings(seg))
        for seg in segments
    )


def _short_flag_chars(args_str: str) -> set[str]:
    """Extract single-letter flags from POSIX-style tokens like -rn or -l."""
    chars: set[str] = set()
    # Stop parsing flags after standalone `--`
    head = re.split(r"(?:^|\s)--(?:\s|$)", args_str, maxsplit=1)[0]
    for m in re.finditer(r"(?:^|\s)-([A-Za-z]+)(?=\s|$)", head):
        chars.update(m.group(1))
    return chars


def _mask_pwsh_foreach_subexpr(raw_seg: str) -> str:
    """Mask quotes in raw_seg, exposing only `$(...)` inside unquoted ForEach-Object blocks."""
    out: list[str] = []
    i = 0
    n = len(raw_seg)
    while i < n:
        ch = raw_seg[i]
        if ch == "@":
            hs_end = _consume_here_string(raw_seg, i)
            if hs_end is not None:
                q = raw_seg[i + 1]
                out.append(f"@{q}{q}@")
                i = hs_end
                continue
        if ch in ('"', "'"):
            end = _consume_quoted_literal(raw_seg, i)
            out.append(ch)
            if end > i + 1 and raw_seg[end - 1] == ch:
                out.append(ch)
            i = end
            continue
        if ch == "|":
            m = re.match(r"\|\s*(?:ForEach-Object|foreach|%)\s*\{", raw_seg[i:], re.I)
            if m:
                out.append(m.group(0))
                i += len(m.group(0))
                brace_depth = 1
                while i < n and brace_depth > 0:
                    bch = raw_seg[i]
                    if bch == "'":
                        end = _consume_quoted_literal(raw_seg, i)
                        out.append("''")
                        i = end
                    elif bch == '"':
                        end = _consume_quoted_literal(raw_seg, i)
                        inner = raw_seg[i + 1 : end - (1 if end > i + 1 and raw_seg[end - 1] == '"' else 0)]
                        # Preserve only $(...) subexpressions inside PowerShell "..."
                        sub_idx = 0
                        sub_n = len(inner)
                        while sub_idx < sub_n:
                            if inner[sub_idx : sub_idx + 2] == "$(":
                                pdepth = 1
                                k = sub_idx + 2
                                out.append("$(")
                                while k < sub_n and pdepth > 0:
                                    sch = inner[k]
                                    if sch in ('"', "'"):
                                        send = _consume_quoted_literal(inner, k)
                                        out.append(sch + sch)
                                        k = send
                                        continue
                                    if sch == "(":
                                        pdepth += 1
                                    elif sch == ")":
                                        pdepth -= 1
                                    out.append(sch)
                                    k += 1
                                sub_idx = k
                            else:
                                sub_idx += 1
                        i = end
                    else:
                        if bch == "{":
                            brace_depth += 1
                        elif bch == "}":
                            brace_depth -= 1
                        out.append(bch)
                        i += 1
                continue
        out.append(ch)
        i += 1
    return "".join(out)


def _seg_has_pwsh_line_trunc(raw_seg: str, masked_seg: str) -> bool:
    if PWSH_LINE_TRUNC_RE.search(masked_seg):
        return True
    if PWSH_FOREACH_STAGE_RE.search(masked_seg):
        subexpr_masked = _mask_pwsh_foreach_subexpr(raw_seg)
        return bool(PWSH_LINE_TRUNC_RE.search(subexpr_masked))
    return False


def _strip_stage_prefixes(stage: str) -> str:
    """Strip leading PowerShell `&` call operator or env var prefixes from a masked stage."""
    s = stage.strip()
    if s.startswith("&"):
        s = s[1:].strip()
    while True:
        m = re.match(r"^[A-Za-z_][A-Za-z0-9_]*=[^\s|;&]*\s+(.*)$", s)
        if not m:
            break
        s = m.group(1).strip()
    return s


def _check_unbounded_search(cmd: str) -> str | None:
    """Return a deny reason if cmd runs an unbounded recursive search, else None."""
    segments = _split_top_level_segments_raw(cmd)
    env_bypass = False

    for raw_seg in segments:
        masked_seg = _mask_quoted_strings(raw_seg)
        if ENV_BYPASS_ASSIGN_RE.match(masked_seg.strip()):
            env_bypass = True
            continue
        if env_bypass:
            continue
        if (
            _is_guard_script_segment(raw_seg)
            or COMMENT_ESCAPE_RE.search(masked_seg)
            or ENV_BYPASS_PREFIX_RE.match(masked_seg.strip())
        ):
            continue

        if (
            _seg_has_stdout_sink(masked_seg)
            or BYTE_OR_COL_CAP_MASKED_RE.search(masked_seg)
            or _seg_has_pwsh_line_trunc(raw_seg, masked_seg)
        ):
            continue

        has_line_only_cap = bool(LINE_COUNT_ONLY_CAP_RE.search(masked_seg))
        line_cap_note = (
            " Note: `head -n` / `Select-Object -First` only limits line count—a single "
            "245 MB minified JSON line still passes straight through and triggers GB/s rewrites."
            if has_line_only_cap
            else ""
        )

        stages = _split_pipeline_stages(masked_seg)
        seen_pwsh_recurse = False

        for raw_stage in stages:
            seg = _strip_stage_prefixes(raw_stage)

            # 1. ripgrep (recursive by default)
            m = RG_CMD_RE.match(seg)
            if m:
                rest = m.group(1)
                short = _short_flag_chars(rest)
                if (
                    short & {"l", "c", "V", "h"}
                    or re.search(
                        r"--(?:files|files-with-matches|files-without-match|count|"
                        r"count-matches|version|help)\b",
                        rest,
                    )
                ):
                    continue
                has_col = bool(
                    re.search(
                        r"(?:--max-columns(?:=|\s+)[1-9]\d*\b|(?:^|\s)-M\s*[1-9]\d*\b)",
                        rest,
                    )
                )
                if not has_col:
                    return (
                        "SSD-Guard blocked unbounded `rg` search to prevent Antigravity "
                        "LogProgress full-log rewrite amplification."
                        f"{line_cap_note} Add `--max-columns 300 --max-columns-preview "
                        "--max-filesize 2M` (or use `-l`/`-c`, redirect to a file, or wrap "
                        f'with `python "{SAFE_RUN_SCRIPT}" --cap-bytes 65536 --max-line-chars 300 -- ...`).'
                    )
                continue

            # 2. recursive grep / egrep / fgrep
            m = GREP_CMD_RE.match(seg)
            if m:
                rest = m.group(1)
                short = _short_flag_chars(rest)
                is_recursive = bool(
                    short & {"r", "R"}
                    or re.search(r"--(?:recursive|dereference-recursive)\b", rest)
                )
                if not is_recursive:
                    continue
                if (
                    short & {"l", "L", "c", "q"}
                    or re.search(
                        r"--(?:files-with-matches|files-without-match|count|quiet|silent)\b",
                        rest,
                    )
                ):
                    continue
                return (
                    "SSD-Guard blocked unbounded recursive `grep` to prevent Antigravity "
                    "LogProgress full-log rewrite amplification."
                    f"{line_cap_note} Either use `-l`/`-c`, pipe through `| head -c 65536`, "
                    "redirect to a file, use `rg --max-columns 300 --max-columns-preview "
                    f'--max-filesize 2M`, or wrap with `python "{SAFE_RUN_SCRIPT}" '
                    "--cap-bytes 65536 --max-line-chars 300 -- ...`."
                )

            # 3. git grep (recursive over tracked files)
            m = GIT_GREP_CMD_RE.match(seg)
            if m:
                rest = m.group(1)
                short = _short_flag_chars(rest)
                if (
                    short & {"l", "c", "q"}
                    or re.search(
                        r"--(?:files-with-matches|name-only|count|quiet)\b",
                        rest,
                    )
                ):
                    continue
                return (
                    "SSD-Guard blocked unbounded `git grep` to prevent minified tracked "
                    "files from bloating task-*.log."
                    f"{line_cap_note} Use `-l`/`-c`, redirect to a file, pipe through "
                    f'`head -c 65536`, or wrap with `python "{SAFE_RUN_SCRIPT}" '
                    "--cap-bytes 65536 --max-line-chars 300 -- ...`."
                )

            # 4. Windows recursive findstr /s or findstr -s
            m = FINDSTR_CMD_RE.match(seg)
            if m:
                rest = m.group(1)
                is_rec = bool(
                    re.search(r"(?:^|\s)[/-][a-zA-Z]*s[a-zA-Z]*(?=\s|$)", rest, re.I)
                )
                if not is_rec:
                    continue
                is_names_only = bool(
                    re.search(r"(?:^|\s)[/-][a-zA-Z]*m[a-zA-Z]*(?=\s|$)", rest, re.I)
                )
                if is_names_only:
                    continue
                return (
                    "SSD-Guard blocked unbounded recursive `findstr /s`."
                    f"{line_cap_note} Use `/m` (filenames only), redirect to a file, or "
                    f'wrap with `python "{SAFE_RUN_SCRIPT}" --cap-bytes 65536 '
                    "--max-line-chars 300 -- ...`."
                )

            # 5. PowerShell recursive Select-String / sls (scoped to the same pipeline)
            m = SELECT_STRING_CMD_RE.match(seg)
            if m:
                rest = m.group(1)
                if not (seen_pwsh_recurse or re.search(r"\*\*", rest)):
                    continue
                if re.search(r"-Quiet\b", rest, re.I):
                    continue
                return (
                    "SSD-Guard blocked unbounded recursive `Select-String`."
                    f"{line_cap_note} Truncate lines (e.g., `| ForEach-Object {{ "
                    '"$($_.Path):$($_.LineNumber): $($_.Line.Substring(0, [Math]::Min(200, $_.Line.Length)))" }` '
                    "with `-First 50`), select `Path` only, redirect to a file, or wrap "
                    f'with `python "{SAFE_RUN_SCRIPT}" --cap-bytes 65536 --max-line-chars 300 -- ...`.'
                )

            if PWSH_RECURSE_RE.search(seg):
                seen_pwsh_recurse = True

    return None


def _all_active_segments_redirected(cmd: str) -> bool:
    """Return True if every non-setup, non-exempt segment redirects both stdout & stderr."""
    segments = _split_top_level_segments_raw(cmd)
    if not segments:
        return True
    env_bypass = False
    for raw_seg in segments:
        masked_seg = _mask_quoted_strings(raw_seg)
        stripped = masked_seg.strip()
        if ENV_BYPASS_ASSIGN_RE.match(stripped):
            env_bypass = True
            continue
        if env_bypass:
            continue
        if (
            _is_guard_script_segment(raw_seg)
            or COMMENT_ESCAPE_RE.search(masked_seg)
            or ENV_BYPASS_PREFIX_RE.match(stripped)
            or BENIGN_SETUP_CMD_RE.match(stripped)
        ):
            continue
        if not _seg_has_full_output_redirection(masked_seg):
            return False
    return True


def handle_pre_tool_use(payload: dict[str, Any]) -> dict[str, Any]:
    tc = payload.get("toolCall") or {}
    tname = str(tc.get("name") or "").lower()
    if tname != "run_command":
        return {"decision": "allow"}

    args = tc.get("args") or {}
    cmd = str(args.get("CommandLine") or args.get("commandLine") or "").strip()
    if not cmd:
        return {"decision": "allow"}

    is_daemon = bool(args.get("IsDaemon") or args.get("isDaemon") or False)
    raw_wait = (
        args.get("WaitMsBeforeAsync")
        if "WaitMsBeforeAsync" in args
        else args.get("waitMsBeforeAsync")
    )
    wait_ms: int | None = None
    if raw_wait is not None:
        try:
            wait_ms = int(raw_wait)
        except (TypeError, ValueError):
            wait_ms = None

    # Trap 1: Unredirected daemon command (runs indefinitely -> unbounded O(T^2) rewrites)
    if is_daemon and not _all_active_segments_redirected(cmd):
        return {
            "decision": "deny",
            "reason": (
                "SSD-Guard blocked unredirected daemon (`IsDaemon: true`): Antigravity's "
                "LogProgress rewrites the entire task-*.log every second on new output "
                "(O(T^2) SSD wear). Redirect BOTH stdout and stderr to a file "
                "(PowerShell: `<cmd> *> scratch/daemon.log`; bash: `<cmd> > scratch/daemon.log 2>&1`) "
                f'or wrap with `python "{SAFE_RUN_SCRIPT}" --log scratch/daemon.log -- <cmd>` '
                "so task-*.log stays near 0 bytes."
            ),
        }

    # Trap 2: Unredirected intentionally backgrounded command (WaitMsBeforeAsync <= 1000)
    if wait_ms is not None and wait_ms <= 1000 and not _all_active_segments_redirected(cmd):
        return {
            "decision": "deny",
            "reason": (
                f"SSD-Guard blocked unredirected background launch (`WaitMsBeforeAsync: {wait_ms}`): "
                "streaming long-running output into task-*.log causes full-file rewrites every "
                "second (O(T^2) SSD wear). Redirect stdout+stderr to a file (`*> scratch/task.log` "
                "or `> scratch/task.log 2>&1`) or wrap with "
                f'`python "{SAFE_RUN_SCRIPT}" --log scratch/task.log -- <cmd>`. '
                "If this is a fast synchronous command, set `WaitMsBeforeAsync` to 5000-10000."
            ),
        }

    # Trap 3: Unbounded recursive text search
    search_reason = _check_unbounded_search(cmd)
    if search_reason:
        return {"decision": "deny", "reason": search_reason}

    return {"decision": "allow"}


# --- Active task-log bloat watchdog ---
def _size_bucket(size_bytes: int) -> str:
    mb = size_bytes / (1024 * 1024)
    bucket = SIZE_BUCKETS_MB[0]
    for b in SIZE_BUCKETS_MB:
        if mb >= b:
            bucket = b
        else:
            break
    return f"{bucket}MB"


def _scan_tasks_dir(
    tasks_dir: Path, now: float, active_window: float
) -> list[dict[str, Any]]:
    hits: list[dict[str, Any]] = []
    if tasks_dir.is_symlink() or not tasks_dir.is_dir():
        return hits
    try:
        with os.scandir(tasks_dir) as it:
            for entry in it:
                name = entry.name
                if not (name.startswith("task-") and name.endswith(".log")):
                    continue
                if not entry.is_file(follow_symlinks=False):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                age = max(0.0, now - st.st_mtime)
                if st.st_size >= WARN_BYTES and age <= active_window:
                    hits.append(
                        {
                            "name": name,
                            "path": entry.path,
                            "size_bytes": st.st_size,
                            "age_sec": age,
                            "bucket": _size_bucket(st.st_size),
                        }
                    )
    except OSError:
        return hits
    hits.sort(key=lambda h: h["size_bytes"], reverse=True)
    return hits


def _format_alert(hits: list[dict[str, Any]], scope: str) -> str:
    lines = [
        f"[SSD-GUARD ALERT — {scope}] Active bloated Antigravity task log(s) detected!",
        "Because Antigravity's LogProgress rewrites the entire task-*.log once per second on new output:",
    ]
    total_gb_hr = 0.0
    for h in hits[:5]:
        mb = h["size_bytes"] / (1024 * 1024)
        gb_hr = (mb * 3600.0) / 1024.0
        total_gb_hr += gb_hr
        lines.append(
            f"- {h['path']} ({mb:.2f} MB, modified {h['age_sec']:.0f}s ago -> "
            f"up to ~{gb_hr:.1f} GB/hr SSD writes while active)"
        )
    if len(hits) > 5:
        lines.append(f"- ...and {len(hits) - 5} more active log(s) >= 2 MB")
    lines.append(
        f"Combined worst-case burn rate: ~{total_gb_hr:.1f} GB/hr. "
        "Action: stop runaway task(s) immediately with `manage_task(kill)` (or notify the user "
        "if the task belongs to another conversation) and rerun with stdout+stderr redirected to "
        "a file or via `ssd_safe_run.py`."
    )
    return "\n".join(lines)


def handle_pre_invocation(payload: dict[str, Any]) -> dict[str, Any]:
    art_dir_raw = str(payload.get("artifactDirectoryPath") or "").strip()
    if not art_dir_raw:
        return {}
    art_dir = Path(art_dir_raw)
    tasks_dir = art_dir / ".system_generated" / "tasks"
    now = time.time()
    hits = _scan_tasks_dir(tasks_dir, now, ACTIVE_WINDOW_CURRENT_SEC)
    if not hits:
        # Healthy fast path: zero disk writes!
        return {}

    # Debounce per (log_name, size_bucket) so we alert once per severity step
    state_path = art_dir / "scratch" / ".ssd_guard_state.json"
    prev: dict[str, str] = {}
    try:
        if state_path.is_file():
            loaded = json.loads(state_path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                prev = {str(k): str(v) for k, v in loaded.items()}
    except Exception:
        prev = {}

    new_hits = [h for h in hits if prev.get(h["name"]) != h["bucket"]]
    if not new_hits:
        return {}

    # Record newly alerted buckets (tiny JSON written ONLY when an alert actually fires)
    for h in new_hits:
        prev[h["name"]] = h["bucket"]
    try:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(prev, indent=2), encoding="utf-8")
    except OSError:
        pass

    return {
        "injectSteps": [
            {"systemMessage": {"systemMessage": _format_alert(new_hits, "Current Session")}}
        ],
        "terminationBehavior": "",
    }


def _discover_brain_roots() -> list[Path]:
    gemini = Path.home() / ".gemini"
    roots: list[Path] = []
    for sub in ("antigravity", "antigravity-cli", "antigravity-ide"):
        b = gemini / sub / "brain"
        if b.is_dir():
            roots.append(b)
    return roots


def handle_session_start(payload: dict[str, Any]) -> dict[str, Any]:
    t0 = time.perf_counter()
    now = time.time()
    hits: list[dict[str, Any]] = []
    for brain in _discover_brain_roots():
        try:
            with os.scandir(brain) as it:
                for entry in it:
                    if time.perf_counter() - t0 > SESSION_SCAN_BUDGET_SEC:
                        break
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    sys_gen = Path(entry.path) / ".system_generated"
                    if sys_gen.is_symlink() or not sys_gen.is_dir():
                        continue
                    tdir = sys_gen / "tasks"
                    hits.extend(_scan_tasks_dir(tdir, now, ACTIVE_WINDOW_GLOBAL_SEC))
        except OSError:
            continue

    if not hits:
        return {}

    hits.sort(key=lambda h: h["size_bytes"], reverse=True)
    return {
        "injectSteps": [
            {
                "systemMessage": {
                    "systemMessage": _format_alert(hits, "Cross-Session Startup Check")
                }
            }
        ]
    }


def main() -> int:
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--event", default="")
    args, _ = parser.parse_known_args()

    event = args.event.strip()
    try:
        raw = sys.stdin.read()
        payload = json.loads(raw) if raw.strip() else {}
        if not isinstance(payload, dict):
            payload = {}
    except Exception:
        payload = {}

    if not event:
        event = str(payload.get("hookEventName") or "").strip()

    try:
        if event == "PreToolUse":
            out = handle_pre_tool_use(payload)
        elif event == "PreInvocation":
            out = handle_pre_invocation(payload)
        elif event == "SessionStart":
            out = handle_session_start(payload)
        else:
            out = {}
    except Exception:
        out = {"decision": "allow"} if event == "PreToolUse" else {}

    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
