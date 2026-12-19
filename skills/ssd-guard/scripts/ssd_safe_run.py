#!/usr/bin/env python3
"""Antigravity SSD Guard — O(1)-Stdout Log Wrapper & Byte/Column-Capped Runner.

Prevents Antigravity's LogProgress O(T^2) SSD write amplification in two modes:

1. Log-redirect mode (default, for builds, renders, training, watchers, daemons):
     python ssd_safe_run.py --log scratch/train.log -- python train.py
   - Streams child stdout+stderr sequentially (O(N) append) to the log file.
   - Emits ZERO bytes to Antigravity stdout while running (0 LogProgress rewrites/sec).
   - Prints a single bounded summary + newest trailing lines on completion, and
     propagates the child's exit code.

2. Byte/column-capped stream mode (for searches like grep/rg/Select-String):
     python ssd_safe_run.py --cap-bytes 65536 --max-line-chars 300 -- git grep "pattern"
   - Reads in fixed 8 KB chunks so even a 500 MB single-line JSON never bloats RAM.
   - Truncates each line to --max-line-chars and stops cleanly at --cap-bytes.
   - Returns 0 when capping an active stream cleanly (or propagates a child's
     non-zero exit code if it already exited non-zero or finished uncapped).
"""
from __future__ import annotations

import argparse
from collections import deque
from datetime import datetime
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

CHUNK_SIZE = 8192


def _normalize_exit_code(rc: int) -> int:
    if os.name != "nt" and rc < 0:
        return 128 + abs(rc)
    return rc


def _default_log_path() -> Path:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    name = f"ssd_safe_{ts}_{os.getpid()}.log"
    scratch = Path.cwd() / "scratch"
    try:
        scratch.mkdir(parents=True, exist_ok=True)
        return scratch / name
    except OSError:
        return Path(tempfile.gettempdir()) / name


def _terminate_proc(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
    except OSError:
        pass


def _spawn(cmd_argv: list[str], shell_cmd: str | None) -> subprocess.Popen[bytes]:
    if shell_cmd is not None:
        return subprocess.Popen(
            shell_cmd,
            shell=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            bufsize=0,
        )
    return subprocess.Popen(
        cmd_argv,
        shell=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        bufsize=0,
    )


def _format_tail_lines(tail_buf: deque[str], tail_bytes: int) -> tuple[list[str], bool]:
    """Select the newest lines from tail_buf fitting within tail_bytes."""
    if not tail_buf or tail_bytes <= 0:
        return [], False
    selected_rev: list[str] = []
    emitted = 0
    truncated_older = False
    for line in reversed(tail_buf):
        raw_line = (line + "\n").encode("utf-8", errors="replace")
        if emitted + len(raw_line) <= tail_bytes:
            selected_rev.append(line)
            emitted += len(raw_line)
        else:
            if not selected_rev:
                raw_body = line.encode("utf-8", errors="replace")
                if tail_bytes >= 8 and len(raw_body) + 1 > tail_bytes:
                    keep = max(1, tail_bytes - 4)
                    tail_slice = raw_body[-keep:].decode("utf-8", errors="ignore")
                    selected_rev.append("..." + tail_slice)
                elif len(raw_body) + 1 > tail_bytes:
                    keep = max(1, tail_bytes - 1)
                    tail_slice = raw_body[-keep:].decode("utf-8", errors="ignore")
                    selected_rev.append(tail_slice)
                else:
                    selected_rev.append(line)
            truncated_older = True
            break
    return list(reversed(selected_rev)), truncated_older


def run_log_mode(
    cmd_argv: list[str],
    shell_cmd: str | None,
    log_path: Path,
    max_log_mb: float,
    tail_lines: int,
    max_line_chars: int,
    tail_bytes: int,
) -> int:
    log_path.parent.mkdir(parents=True, exist_ok=True)
    max_log_bytes = int(max_log_mb * 1024 * 1024) if max_log_mb > 0 else 0
    max_line_chars = max(1, max_line_chars)

    t0 = time.perf_counter()
    proc = _spawn(cmd_argv, shell_cmd)
    assert proc.stdout is not None

    total_bytes = 0
    written_bytes = 0
    log_capped = False
    tail_buf: deque[str] = deque(maxlen=max(1, tail_lines)) if tail_lines > 0 else deque(maxlen=1)
    cur_line = bytearray()
    cur_line_truncated = False
    line_cap_bytes = max(64, max_line_chars * 4)

    try:
        try:
            with open(log_path, "wb") as lf:
                while True:
                    chunk = proc.stdout.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    total_bytes += len(chunk)

                    # Sequential O(N) append to log file up to --max-log-mb
                    if max_log_bytes == 0 or written_bytes < max_log_bytes:
                        to_write = chunk
                        if max_log_bytes > 0 and written_bytes + len(chunk) > max_log_bytes:
                            to_write = chunk[: max_log_bytes - written_bytes]
                            log_capped = True
                        if to_write:
                            lf.write(to_write)
                            written_bytes += len(to_write)
                    else:
                        log_capped = True

                    if tail_lines <= 0:
                        continue

                    # Maintain bounded tail lines without ever buffering giant single lines
                    start = 0
                    while True:
                        nl = chunk.find(b"\n", start)
                        if nl == -1:
                            rem = chunk[start:]
                            if len(cur_line) < line_cap_bytes:
                                space = line_cap_bytes - len(cur_line)
                                cur_line.extend(rem[:space])
                                if len(rem) > space:
                                    cur_line_truncated = True
                            else:
                                cur_line_truncated = True
                            break
                        part = chunk[start:nl]
                        if len(cur_line) < line_cap_bytes:
                            space = line_cap_bytes - len(cur_line)
                            cur_line.extend(part[:space])
                            if len(part) > space:
                                cur_line_truncated = True
                        else:
                            cur_line_truncated = True
                        text = cur_line.decode("utf-8", errors="replace").rstrip("\r")
                        if len(text) > max_line_chars or cur_line_truncated:
                            text = text[:max_line_chars] + " ...[truncated]"
                        tail_buf.append(text)
                        cur_line.clear()
                        cur_line_truncated = False
                        start = nl + 1

                if tail_lines > 0 and cur_line:
                    text = cur_line.decode("utf-8", errors="replace").rstrip("\r")
                    if len(text) > max_line_chars or cur_line_truncated:
                        text = text[:max_line_chars] + " ...[truncated]"
                    tail_buf.append(text)

                if log_capped:
                    lf.write(
                        f"\n[ssd_safe_run] Log file capped at {max_log_mb:g} MB "
                        f"(total stream was {total_bytes / (1024 * 1024):.2f} MB).\n".encode("utf-8")
                    )
        finally:
            if proc.stdout is not None:
                proc.stdout.close()

        rc = _normalize_exit_code(proc.wait())
    except KeyboardInterrupt:
        _terminate_proc(proc)
        raise

    elapsed = time.perf_counter() - t0

    # Emit ONE bounded summary on completion (Antigravity task-*.log stays < 5 KB!)
    print(
        f"[ssd_safe_run] exit={rc} elapsed={elapsed:.1f}s "
        f"stream_bytes={total_bytes} log_bytes={written_bytes}"
        f"{' (CAPPED)' if log_capped else ''}"
    )
    print(f"[ssd_safe_run] log_file={log_path}")
    if tail_lines > 0 and tail_buf and tail_bytes > 0:
        selected, truncated_older = _format_tail_lines(tail_buf, tail_bytes)
        if selected:
            print(f"--- Last {len(selected)} line(s) ---")
            if truncated_older:
                print("...[older tail truncated at tail_bytes cap; inspect log_file with read_file]")
            for line in selected:
                sys.stdout.write(line + "\n")
    return rc


def run_capped_stream_mode(
    cmd_argv: list[str],
    shell_cmd: str | None,
    cap_bytes: int,
    max_line_chars: int,
) -> int:
    """Stream stdout+stderr with strict per-line char cap and total byte cap."""
    max_line_chars = max(1, max_line_chars)
    proc = _spawn(cmd_argv, shell_cmd)
    assert proc.stdout is not None

    emitted_bytes = 0
    capped = False
    cur_line = bytearray()
    cur_truncated = False
    line_cap_bytes = max(64, max_line_chars * 4)

    def _flush_line() -> bool:
        nonlocal emitted_bytes, capped, cur_truncated
        base_text = cur_line.decode("utf-8", errors="replace").rstrip("\r")
        was_truncated = len(base_text) > max_line_chars or cur_truncated
        base_trimmed = base_text[:max_line_chars]
        display = (base_trimmed + " ...[line truncated]") if was_truncated else base_text
        out_str = display + "\n"
        out_len = len(out_str.encode("utf-8", errors="replace"))
        if emitted_bytes + out_len > cap_bytes:
            if emitted_bytes == 0 and cap_bytes > 0:
                suffix = " ...[line truncated]\n"
                suffix_len = len(suffix.encode("utf-8"))
                raw_base = base_trimmed.encode("utf-8", errors="replace")
                if cap_bytes > suffix_len:
                    body = raw_base[: cap_bytes - suffix_len].decode(
                        "utf-8", errors="ignore"
                    )
                    fit_str = body + suffix
                elif cap_bytes > 1:
                    body = raw_base[: cap_bytes - 1].decode("utf-8", errors="ignore")
                    fit_str = body + "\n"
                else:
                    fit_str = "\n"
                sys.stdout.write(fit_str)
                emitted_bytes += len(fit_str.encode("utf-8", errors="replace"))
                cur_line.clear()
                cur_truncated = False
            capped = True
            return False
        sys.stdout.write(out_str)
        emitted_bytes += out_len
        cur_line.clear()
        cur_truncated = False
        return True

    already_rc: int | None = None
    try:
        try:
            while not capped:
                chunk = proc.stdout.read(CHUNK_SIZE)
                if not chunk:
                    break
                start = 0
                while start < len(chunk):
                    nl = chunk.find(b"\n", start)
                    if nl == -1:
                        rem = chunk[start:]
                        if len(cur_line) < line_cap_bytes:
                            space = line_cap_bytes - len(cur_line)
                            cur_line.extend(rem[:space])
                            if len(rem) > space:
                                cur_truncated = True
                        else:
                            cur_truncated = True
                        break
                    part = chunk[start:nl]
                    if len(cur_line) < line_cap_bytes:
                        space = line_cap_bytes - len(cur_line)
                        cur_line.extend(part[:space])
                        if len(part) > space:
                            cur_truncated = True
                    else:
                        cur_truncated = True
                    if not _flush_line():
                        break
                    start = nl + 1

            if not capped and cur_line:
                _flush_line()
        finally:
            if capped:
                already_rc = proc.poll()
                if already_rc is None:
                    _terminate_proc(proc)
            if proc.stdout is not None:
                proc.stdout.close()

        rc = _normalize_exit_code(proc.wait())
    except KeyboardInterrupt:
        _terminate_proc(proc)
        raise

    if capped:
        if already_rc is not None and already_rc != 0:
            norm_already = _normalize_exit_code(already_rc)
            sys.stdout.write(
                f"\n[ssd_safe_run] Output capped at {cap_bytes} bytes "
                f"(max {max_line_chars} chars/line; child exited {norm_already}). "
                "Narrow your search or use --log <file>.\n"
            )
            return norm_already
        sys.stdout.write(
            f"\n[ssd_safe_run] Output capped at {cap_bytes} bytes "
            f"(max {max_line_chars} chars/line). Narrow your search or use --log <file>.\n"
        )
        return 0
    return rc


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run commands safely without triggering Antigravity LogProgress SSD write amplification."
    )
    parser.add_argument(
        "--log",
        default="",
        help="Redirect all stdout+stderr sequentially to this file (default: scratch/ssd_safe_<ts>.log).",
    )
    parser.add_argument(
        "--max-log-mb",
        type=float,
        default=200.0,
        help="Max size (MB) of redirected log file; 0 = unlimited (default: 200).",
    )
    parser.add_argument(
        "--tail-lines",
        type=int,
        default=25,
        help="Number of final lines printed on exit in log mode (default: 25).",
    )
    parser.add_argument(
        "--tail-bytes",
        type=int,
        default=4096,
        help="Max bytes of tail summary printed on exit in log mode (default: 4096).",
    )
    parser.add_argument(
        "--cap-bytes",
        type=int,
        default=0,
        help="If > 0, stream directly to stdout capped at N bytes total (ideal for searches, e.g. 65536).",
    )
    parser.add_argument(
        "--max-line-chars",
        type=int,
        default=300,
        help="Maximum characters retained per line (default: 300).",
    )
    parser.add_argument(
        "--shell",
        default=None,
        help="Execute a shell command string instead of positional argv after `--`.",
    )
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Command to run (prefix with `--`).",
    )
    args = parser.parse_args()

    cmd_argv = list(args.command)
    if cmd_argv and cmd_argv[0] == "--":
        cmd_argv = cmd_argv[1:]

    if args.shell is None and not cmd_argv:
        parser.error("Provide a command after `--` or via `--shell \"...\"`.")
    if args.max_line_chars <= 0:
        parser.error("--max-line-chars must be > 0.")
    if args.cap_bytes < 0:
        parser.error("--cap-bytes must be >= 0.")
    if args.tail_lines < 0:
        parser.error("--tail-lines must be >= 0.")
    if args.tail_bytes < 0:
        parser.error("--tail-bytes must be >= 0.")

    try:
        if args.cap_bytes > 0:
            return run_capped_stream_mode(
                cmd_argv=cmd_argv,
                shell_cmd=args.shell,
                cap_bytes=args.cap_bytes,
                max_line_chars=args.max_line_chars,
            )

        log_path = Path(args.log).expanduser() if args.log else _default_log_path()
        return run_log_mode(
            cmd_argv=cmd_argv,
            shell_cmd=args.shell,
            log_path=log_path,
            max_log_mb=args.max_log_mb,
            tail_lines=args.tail_lines,
            max_line_chars=args.max_line_chars,
            tail_bytes=args.tail_bytes,
        )
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        sys.stderr.write(f"[ssd_safe_run] Failed to start command: {exc}\n")
        return 127


if __name__ == "__main__":
    raise SystemExit(main())
