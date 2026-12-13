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
EXEMPT_RE = re.compile(
    r"(?:#\s*ssd-guard-ok\b|\bSSD_GUARD_BYPASS\s*=\s*1\b|"
    r"\bssd_safe_run\.py\b|\bssd_audit\.py\b|\bssd_patch_check\.py\b)",
    re.I,
)

# --- Output redirection detection ---
# PowerShell all-stream (*> / *>>) and bash all-stream (&> / &>>) redirects
ALL_STREAM_REDIRECT_RE = re.compile(
    r"(?:^|[\s\"'\)])(?:\*|&)>>?\s*(?!&[12]\b)(?:\"[^\"]*\"|'[^']*'|[^\s|;&<>]+)",
    re.I,
)

# Stdout redirect to file or null (excluding ->, =>, >=, <=, <>, 2>, >&1, >&2)
STDOUT_FILE_REDIRECT_RE = re.compile(
    r"(?<![-<>=2\*&])(?:(?<!\w)1)?>>?\s*(?!&[12]\b)"
    r"(?:\"[^\"]*\"|'[^']*'|\$null|/dev/null|NUL\b|[^\s|;&<>\"']+)",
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

# Detached Start-Process (safe unless -NoNewWindow without -RedirectStandardOutput)
START_PROCESS_RE = re.compile(r"(?:^|[;&|\r\n]\s*)(?:Start-Process|saps)\b", re.I)
START_PROCESS_NO_NEW_WINDOW_RE = re.compile(r"-NoNewWindow\b", re.I)
START_PROCESS_REDIR_OUT_RE = re.compile(r"-RedirectStandardOutput\b", re.I)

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

# PowerShell pipeline truncation (may appear inside "$($_.Line.Substring(...))")
PWSH_LINE_TRUNC_RE = re.compile(
    r"\|\s*(?:ForEach-Object|foreach|%)\s*\{[^}]*(?:\.Substring\s*\(|\[0\.\.\d+\])",
    re.I | re.S,
)

LINE_COUNT_ONLY_CAP_RE = re.compile(
    r"(?:\|\s*head\s+(?:-n\s*\d+|-\d+\b)|"
    r"\|\s*(?:Select-Object|select)\s+[^\n;&|]*-(?:First|Last)\s+\d+)",
    re.I,
)

# --- Command-boundary search matchers ---
CMD_SEP_RE = re.compile(r"(?:^|[;&|\r\n]+)\s*")

RG_CMD_RE = re.compile(r"^(?:rg(?:\.exe)?)\b(.*)$", re.I)
GREP_CMD_RE = re.compile(r"^(?:(?:e|f)?grep(?:\.exe)?)\b(.*)$", re.I)
GIT_GREP_CMD_RE = re.compile(r"^git(?:\.exe)?\s+(?:-[^\n;&|]*\s+)*grep\b(.*)$", re.I)
FINDSTR_CMD_RE = re.compile(r"^findstr(?:\.exe)?\b(.*)$", re.I)
SELECT_STRING_CMD_RE = re.compile(r"^(?:Select-String|sls)\b(.*)$", re.I)

PWSH_RECURSE_RE = re.compile(
    r"(?:(?:Get-ChildItem|gci|ls|dir)\b[^\n;&|]*-Recurse\b|"
    r"-Path\s+[^\n;&|]*\*\*)",
    re.I,
)


def _mask_quoted_strings(cmd: str) -> str:
    """Replace content inside single/double quotes with empty quotes.

    Prevents characters like `>`, `|`, `;`, or command names inside search
    patterns or `python -c "..."` literals from fooling shell parsing, while
    preserving quoted redirect targets (`> ""`) and unquoted operators.
    """
    out: list[str] = []
    i = 0
    n = len(cmd)
    while i < n:
        ch = cmd[i]
        if ch == '"':
            out.append('"')
            i += 1
            while i < n:
                if cmd[i] in ("\\", "`") and i + 1 < n:
                    i += 2
                    continue
                if cmd[i] == '"':
                    out.append('"')
                    i += 1
                    break
                i += 1
        elif ch == "'":
            out.append("'")
            i += 1
            while i < n:
                if cmd[i] == "'" and i + 1 < n and cmd[i + 1] == "'":
                    i += 2
                    continue
                if cmd[i] == "'":
                    out.append("'")
                    i += 1
                    break
                i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def has_stdout_sink(cmd: str) -> bool:
    """True if stdout is redirected to a file/null sink rather than task-*.log."""
    masked = _mask_quoted_strings(cmd)
    if ALL_STREAM_REDIRECT_RE.search(masked):
        return True
    if STDOUT_FILE_REDIRECT_RE.search(masked):
        return True
    if PWSH_STDOUT_SINK_RE.search(masked):
        return True
    if START_PROCESS_RE.search(masked):
        if START_PROCESS_REDIR_OUT_RE.search(masked) or not START_PROCESS_NO_NEW_WINDOW_RE.search(masked):
            return True
    return False


def has_full_output_redirection(cmd: str) -> bool:
    """True if BOTH stdout and stderr are redirected away from task-*.log."""
    masked = _mask_quoted_strings(cmd)
    if ALL_STREAM_REDIRECT_RE.search(masked):
        return True
    if START_PROCESS_RE.search(masked):
        if START_PROCESS_REDIR_OUT_RE.search(masked) or not START_PROCESS_NO_NEW_WINDOW_RE.search(masked):
            return True
    if (STDOUT_FILE_REDIRECT_RE.search(masked) or PWSH_STDOUT_SINK_RE.search(masked)) and (
        STDERR_REDIRECT_RE.search(masked)
    ):
        return True
    return False


def _short_flag_chars(args_str: str) -> set[str]:
    """Extract single-letter flags from POSIX-style tokens like -rn or -l."""
    chars: set[str] = set()
    # Stop parsing flags after standalone `--`
    head = re.split(r"(?:^|\s)--(?:\s|$)", args_str, maxsplit=1)[0]
    for m in re.finditer(r"(?:^|\s)-([A-Za-z]+)(?=\s|$)", head):
        chars.update(m.group(1))
    return chars


def _split_segments(masked_cmd: str) -> list[str]:
    """Split a quote-masked shell command line into command segments."""
    return [seg.strip() for seg in CMD_SEP_RE.split(masked_cmd) if seg.strip()]


def _check_unbounded_search(cmd: str) -> str | None:
    """Return a deny reason if cmd runs an unbounded recursive search, else None."""
    masked = _mask_quoted_strings(cmd)
    if (
        has_stdout_sink(cmd)
        or BYTE_OR_COL_CAP_MASKED_RE.search(masked)
        or PWSH_LINE_TRUNC_RE.search(cmd)
    ):
        return None

    has_line_only_cap = bool(LINE_COUNT_ONLY_CAP_RE.search(masked))
    line_cap_note = (
        " Note: `head -n` / `Select-Object -First` only limits line count—a single "
        "245 MB minified JSON line still passes straight through and triggers GB/s rewrites."
        if has_line_only_cap
        else ""
    )

    segments = _split_segments(masked)
    has_pwsh_recurse = bool(PWSH_RECURSE_RE.search(masked))

    for seg in segments:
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
                re.search(r"(?:--max-columns\b|(?:^|\s)-M\s*\d+)", rest)
            )
            has_fsize = bool(re.search(r"--max-filesize\b", rest))
            if not (has_col and has_fsize):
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

        # 4. Windows recursive findstr /s
        m = FINDSTR_CMD_RE.match(seg)
        if m:
            rest = m.group(1)
            is_rec = bool(re.search(r"(?:^|\s)/[a-zA-Z]*s[a-zA-Z]*(?=\s|$)", rest, re.I))
            if not is_rec:
                continue
            is_names_only = bool(
                re.search(r"(?:^|\s)/[a-zA-Z]*m[a-zA-Z]*(?=\s|$)", rest, re.I)
            )
            if is_names_only:
                continue
            return (
                "SSD-Guard blocked unbounded recursive `findstr /s`."
                f"{line_cap_note} Use `/m` (filenames only), redirect to a file, or "
                f'wrap with `python "{SAFE_RUN_SCRIPT}" --cap-bytes 65536 '
                "--max-line-chars 300 -- ...`."
            )

        # 5. PowerShell recursive Select-String / sls
        m = SELECT_STRING_CMD_RE.match(seg)
        if m:
            rest = m.group(1)
            if not (has_pwsh_recurse or re.search(r"\*\*", rest)):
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

    return None


def handle_pre_tool_use(payload: dict[str, Any]) -> dict[str, Any]:
    tc = payload.get("toolCall") or {}
    tname = str(tc.get("name") or "").lower()
    if tname != "run_command":
        return {"decision": "allow"}

    args = tc.get("args") or {}
    cmd = str(args.get("CommandLine") or args.get("commandLine") or "").strip()
    if not cmd or EXEMPT_RE.search(cmd):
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
    if is_daemon and not has_full_output_redirection(cmd):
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
    if wait_ms is not None and wait_ms <= 1000 and not has_full_output_redirection(cmd):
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
    if not tasks_dir.is_dir():
        return hits
    try:
        with os.scandir(tasks_dir) as it:
            for entry in it:
                name = entry.name
                if not (name.startswith("task-") and name.endswith(".log")):
                    continue
                try:
                    st = entry.stat()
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
                    if not entry.is_dir():
                        continue
                    tdir = Path(entry.path) / ".system_generated" / "tasks"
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
