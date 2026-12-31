#!/usr/bin/env python3
"""Antigravity SSD Guard — Runtime Write-Amplification Self-Test Harness.

Profiles any local command, daemon, or integration test to detect accidental
SSD write amplification before shipping — catching both full-file rewrites
(Antigravity LogProgress pattern) and unbatched tiny SQLite/DB page commits
(Intel CIP esrv_svc.exe 4 KB thrashing pattern).

Features:
- Zero external dependencies (Python 3.10+ stdlib).
- Windows: keeps a PROCESS_QUERY_LIMITED_INFORMATION handle open across child
  exit so final lifetime GetProcessIoCounters (WriteTransferCount &
  WriteOperationCount) are captured accurately with zero race conditions.
- Linux: samples /proc/<pid>/io (write_bytes, wchar, syscw) across the process
  tree while running, plus wait4 rusage fallback.
- macOS: captures kernel wait4 rusage ru_oublock (512-byte filesystem output
  blocks) alongside --watch-dir hot-file mtime churn tracking.
- Optional CI budget gates (--max-gb-per-day, --max-write-mb, --max-amp,
  --fail-on-small-block-thrash) returning exit code 1 on regression.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
from pathlib import Path
import platform
import subprocess
import sys
import time
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import ssd_audit  # noqa: E402


def _snapshot_dir(watch_dir: Path) -> dict[str, tuple[int, int]]:
    """Return {rel_path: (size_bytes, mtime_ns)} for regular files in watch_dir."""
    snap: dict[str, tuple[int, int]] = {}
    if not watch_dir.is_dir():
        return snap
    for root, _, filenames in os.walk(watch_dir):
        for fname in filenames:
            p = Path(root) / fname
            try:
                if p.is_symlink():
                    continue
                st = p.stat()
                rel = str(p.relative_to(watch_dir))
                snap[rel] = (st.st_size, st.st_mtime_ns)
            except OSError:
                continue
    return snap


def _linux_tree_pids(root_pid: int) -> set[int]:
    """Collect root_pid and descendant PIDs via /proc/<pid>/task/*/children."""
    pids: set[int] = {root_pid}
    frontier = [root_pid]
    while frontier:
        cur = frontier.pop()
        task_dir = Path(f"/proc/{cur}/task")
        try:
            for tid_entry in os.scandir(task_dir):
                children_file = Path(tid_entry.path) / "children"
                try:
                    raw = children_file.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                for tok in raw.split():
                    if tok.isdigit():
                        cpid = int(tok)
                        if cpid not in pids:
                            pids.add(cpid)
                            frontier.append(cpid)
        except OSError:
            continue
    return pids


def _terminate_proc(proc: subprocess.Popen[Any]) -> None:
    if proc.poll() is not None:
        return
    try:
        proc.terminate()
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3.0)
    except OSError:
        pass


def _wait_with_rusage(proc: subprocess.Popen[Any]) -> tuple[int, int | None]:
    """Wait for proc and return (returncode, rusage_oublock_bytes or None)."""
    if hasattr(os, "wait4") and proc.returncode is None:
        try:
            _, status, rusage = os.wait4(proc.pid, 0)
            if os.WIFEXITED(status):
                rc = os.WEXITSTATUS(status)
            elif os.WIFSIGNALED(status):
                rc = 128 + os.WTERMSIG(status)
            else:
                rc = 0
            proc.returncode = rc
            oublock_bytes = int(getattr(rusage, "ru_oublock", 0)) * 512
            return rc, oublock_bytes
        except ChildProcessError:
            pass
    rc = proc.wait()
    if rc < 0:
        rc = 128 + abs(rc)
    return rc, None


def evaluate_budget(
    metrics: dict[str, Any],
    max_gb_per_day: float | None = None,
    max_write_mb: float | None = None,
    max_amp: float | None = None,
    fail_on_small_block: bool = False,
) -> list[str]:
    """Return list of budget violation descriptions (empty if all budgets pass)."""
    violations: list[str] = []
    proj = metrics.get("projected_gb_per_day")
    if max_gb_per_day is not None and proj is not None and proj > max_gb_per_day:
        violations.append(
            f"Projected daily writes {proj:.3f} GB/day exceeds --max-gb-per-day {max_gb_per_day:.3f}"
        )
    w_mb = metrics.get("write_mb")
    if max_write_mb is not None and w_mb is not None and w_mb > max_write_mb:
        violations.append(
            f"Observed writes {w_mb:.3f} MB exceeds --max-write-mb {max_write_mb:.3f}"
        )
    amp = metrics.get("amplification_ratio")
    if max_amp is not None and amp is not None and amp > max_amp:
        violations.append(
            f"Write amplification {amp:.1f}x exceeds --max-amp {max_amp:.1f}x"
        )
    if fail_on_small_block and metrics.get("small_block_thrash_detected"):
        violations.append(
            f"Small-block write thrashing detected ({metrics.get('write_ops')} ops at "
            f"{metrics.get('avg_kb_per_op')} KB/op, {metrics.get('write_ops_per_sec')} ops/s)"
        )
    return violations


def run_benchmark(
    cmd_argv: list[str],
    shell_cmd: str | None = None,
    duration_sec: float = 0.0,
    watch_dir: Path | None = None,
    poll_interval: float = 0.25,
    child_log: Path | None = None,
) -> dict[str, Any]:
    system = platform.system()
    snap0 = _snapshot_dir(watch_dir) if watch_dir else {}
    prev_snap = dict(snap0)
    mtime_ticks: dict[str, int] = {}

    out_stream: Any = subprocess.DEVNULL
    log_fp = None
    if child_log is not None:
        child_log.parent.mkdir(parents=True, exist_ok=True)
        log_fp = open(child_log, "wb")
        out_stream = log_fp

    t0 = time.perf_counter()
    win_handle = None
    proc: subprocess.Popen[Any] | None = None

    # Track per-PID peak counters on Linux across process tree
    linux_peak: dict[int, dict[str, int]] = {}
    stopped_by_duration = False

    try:
        if shell_cmd is not None:
            proc = subprocess.Popen(
                shell_cmd,
                shell=True,
                stdout=out_stream,
                stderr=subprocess.STDOUT,
            )
        else:
            proc = subprocess.Popen(
                cmd_argv,
                shell=False,
                stdout=out_stream,
                stderr=subprocess.STDOUT,
            )

        if system == "Windows":
            try:
                PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
                kernel32 = ssd_audit._get_kernel32()
                h = kernel32.OpenProcess(
                    PROCESS_QUERY_LIMITED_INFORMATION, False, int(proc.pid)
                )
                if h and h != ctypes.c_void_p(-1).value:
                    win_handle = h
            except Exception:
                win_handle = None

        while True:
            now_elapsed = time.perf_counter() - t0
            if system == "Linux":
                for pid in _linux_tree_pids(proc.pid):
                    c = ssd_audit.get_process_io_counters_fast(pid)
                    if c:
                        prev_c = linux_peak.get(pid)
                        if prev_c is None:
                            linux_peak[pid] = dict(c)
                        else:
                            for k, v in c.items():
                                if v > prev_c.get(k, 0):
                                    prev_c[k] = v

            if watch_dir is not None:
                cur_snap = _snapshot_dir(watch_dir)
                for rel, (_, mt) in cur_snap.items():
                    old = prev_snap.get(rel)
                    if old is not None and mt != old[1]:
                        mtime_ticks[rel] = mtime_ticks.get(rel, 0) + 1
                prev_snap = cur_snap

            if proc.poll() is not None:
                break
            if duration_sec > 0 and now_elapsed >= duration_sec:
                stopped_by_duration = True
                _terminate_proc(proc)
                break
            time.sleep(max(0.05, poll_interval))

        rc, rusage_oublock_bytes = _wait_with_rusage(proc)
        elapsed = max(0.001, time.perf_counter() - t0)

        # Read final Windows lifetime IO counters from held handle AFTER process exit
        write_bytes: int | None = None
        write_ops: int | None = None
        read_bytes: int | None = None
        counter_source = "unavailable"

        if system == "Windows" and win_handle is not None:
            try:
                kernel32 = ssd_audit._get_kernel32()
                counters = ssd_audit.IO_COUNTERS()
                if kernel32.GetProcessIoCounters(win_handle, ctypes.byref(counters)):
                    write_bytes = int(counters.WriteTransferCount)
                    write_ops = int(counters.WriteOperationCount)
                    read_bytes = int(counters.ReadTransferCount)
                    counter_source = "win32_GetProcessIoCounters"
            except Exception:
                pass
        elif system == "Linux" and linux_peak:
            disk_wb = sum(c.get("write_bytes", 0) for c in linux_peak.values())
            wchar_wb = sum(c.get("wchar", 0) for c in linux_peak.values())
            write_bytes = max(disk_wb, wchar_wb)
            write_ops = sum(c.get("write_ops", 0) for c in linux_peak.values())
            read_bytes = sum(c.get("read_bytes", 0) for c in linux_peak.values())
            counter_source = "linux_proc_io"
        elif rusage_oublock_bytes is not None:
            write_bytes = rusage_oublock_bytes
            counter_source = "posix_wait4_ru_oublock"
    finally:
        if win_handle is not None:
            try:
                ssd_audit._get_kernel32().CloseHandle(win_handle)
            except Exception:
                pass
        if log_fp is not None:
            log_fp.close()

    # Final watch_dir diff & hot-churn analysis
    snap1 = _snapshot_dir(watch_dir) if watch_dir else {}
    net_dir_growth = 0
    total_final_bytes = 0
    hot_churn_files: list[dict[str, Any]] = []
    if watch_dir is not None:
        for rel, (sz1, mt1) in snap1.items():
            total_final_bytes += sz1
            sz0, mt0 = snap0.get(rel, (0, 0))
            delta = sz1 - sz0
            if delta > 0:
                net_dir_growth += delta
            ticks = mtime_ticks.get(rel, 0)
            if mt1 != mt0 and ticks == 0:
                ticks = 1
            if ticks >= 3:
                hot_churn_files.append(
                    {
                        "file": rel,
                        "mtime_ticks": ticks,
                        "before_bytes": sz0,
                        "after_bytes": sz1,
                        "size_delta_bytes": delta,
                    }
                )
        hot_churn_files.sort(key=lambda x: x["mtime_ticks"], reverse=True)

    write_mb = round(write_bytes / (1024 * 1024), 4) if write_bytes is not None else None
    bytes_per_sec = (write_bytes / elapsed) if write_bytes is not None else None
    projected_gb_per_day = (
        round((bytes_per_sec * 86400.0) / (1024**3), 4)
        if bytes_per_sec is not None
        else None
    )
    avg_kb_per_op = (
        round((write_bytes / write_ops) / 1024.0, 2)
        if (write_bytes is not None and write_ops and write_ops > 0)
        else None
    )
    write_ops_per_sec = (
        round(write_ops / elapsed, 1) if write_ops is not None else None
    )

    # Small-block thrashing signature (Intel CIP 4 KB SQLite commit pattern)
    small_block_thrash = bool(
        write_ops is not None
        and avg_kb_per_op is not None
        and write_ops_per_sec is not None
        and write_ops >= 100
        and avg_kb_per_op <= 8.0
        and write_ops_per_sec >= 10.0
    )

    amp_ratio: float | None = None
    in_place_churn = False
    if watch_dir is not None and write_bytes is not None:
        if net_dir_growth > 0:
            amp_ratio = round(write_bytes / net_dir_growth, 2)
        elif write_bytes >= 64 * 1024:
            in_place_churn = True
            amp_ratio = round(write_bytes / 1024.0, 2)

    return {
        "platform": system,
        "command": shell_cmd if shell_cmd is not None else cmd_argv,
        "exit_code": rc,
        "stopped_by_duration": stopped_by_duration,
        "elapsed_sec": round(elapsed, 3),
        "counter_source": counter_source,
        "write_bytes": write_bytes,
        "write_mb": write_mb,
        "read_bytes": read_bytes,
        "write_ops": write_ops,
        "write_ops_per_sec": write_ops_per_sec,
        "avg_kb_per_op": avg_kb_per_op,
        "projected_gb_per_day": projected_gb_per_day,
        "small_block_thrash_detected": small_block_thrash,
        "watch_dir": str(watch_dir) if watch_dir else None,
        "net_dir_growth_bytes": net_dir_growth if watch_dir else None,
        "final_dir_bytes": total_final_bytes if watch_dir else None,
        "amplification_ratio": amp_ratio,
        "in_place_churn_detected": in_place_churn,
        "hot_churn_files": hot_churn_files[:15],
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Profile a command/app for SSD write amplification and enforce CI write budgets."
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=0.0,
        help="Stop long-running daemon/loop after N seconds (0 = wait until exit).",
    )
    parser.add_argument(
        "--watch-dir",
        default=None,
        help="Data directory written by the app (computes write-amplification ratio & hot-file churn).",
    )
    parser.add_argument(
        "--child-log",
        default=None,
        help="Optional file to capture child stdout/stderr (default: discarded so task logs stay 0 B).",
    )
    parser.add_argument(
        "--max-gb-per-day",
        type=float,
        default=None,
        help="CI gate: fail (exit 1) if projected daily write volume exceeds this GB/day budget.",
    )
    parser.add_argument(
        "--max-write-mb",
        type=float,
        default=None,
        help="CI gate: fail (exit 1) if total observed writes exceed this MB budget.",
    )
    parser.add_argument(
        "--max-amp",
        type=float,
        default=None,
        help="CI gate: fail (exit 1) if write amplification ratio exceeds this multiplier.",
    )
    parser.add_argument(
        "--fail-on-small-block-thrash",
        action="store_true",
        help="CI gate: fail (exit 1) if small-block (<=8 KB/op, >=10 ops/s) thrashing is detected.",
    )
    parser.add_argument(
        "--shell",
        default=None,
        help="Run a shell command string instead of argv after `--`.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    parser.add_argument(
        "command",
        nargs=argparse.REMAINDER,
        help="Command to profile (prefix with `--`).",
    )
    args = parser.parse_args()

    cmd_argv = list(args.command)
    if cmd_argv and cmd_argv[0] == "--":
        cmd_argv = cmd_argv[1:]
    if args.shell is None and not cmd_argv:
        parser.error("Provide a command after `--` or via `--shell \"...\"`.")

    watch_path = Path(args.watch_dir).expanduser().resolve() if args.watch_dir else None
    child_log = Path(args.child_log).expanduser().resolve() if args.child_log else None

    metrics = run_benchmark(
        cmd_argv=cmd_argv,
        shell_cmd=args.shell,
        duration_sec=args.duration,
        watch_dir=watch_path,
        child_log=child_log,
    )
    violations = evaluate_budget(
        metrics,
        max_gb_per_day=args.max_gb_per_day,
        max_write_mb=args.max_write_mb,
        max_amp=args.max_amp,
        fail_on_small_block=args.fail_on_small_block_thrash,
    )
    metrics["budget_violations"] = violations
    metrics["verdict"] = "FAIL" if violations else "PASS"

    if args.json:
        print(json.dumps(metrics, indent=2))
    else:
        print(f"=== Antigravity SSD Guard — Runtime I/O Bench ({metrics['verdict']}) ===")
        print(
            f"Platform: {metrics['platform']} ({metrics['counter_source']}) | "
            f"Elapsed: {metrics['elapsed_sec']}s | Exit: {metrics['exit_code']}"
            f"{' (stopped at --duration)' if metrics['stopped_by_duration'] else ''}"
        )
        w_str = f"{metrics['write_mb']:.3f} MB" if metrics["write_mb"] is not None else "n/a"
        proj_str = (
            f"{metrics['projected_gb_per_day']:.3f} GB/day"
            if metrics["projected_gb_per_day"] is not None
            else "n/a"
        )
        ops_str = (
            f"{metrics['write_ops']} ops ({metrics['write_ops_per_sec']} ops/s, "
            f"avg {metrics['avg_kb_per_op']} KB/op)"
            if metrics["write_ops"] is not None
            else "n/a"
        )
        print(f"Process Writes: {w_str} | Projected Rate: {proj_str}")
        print(f"Write Ops:      {ops_str}")
        if metrics["small_block_thrash_detected"]:
            print(
                "  [WARN] Small-block write thrashing detected (<= 8 KB/op at >= 10 ops/s) — "
                "classic unbatched SQLite/DB commit pattern!"
            )
        if watch_path is not None:
            growth_mb = (metrics["net_dir_growth_bytes"] or 0) / (1024 * 1024)
            amp_str = (
                f"{metrics['amplification_ratio']}x"
                if metrics["amplification_ratio"] is not None
                else "n/a"
            )
            churn_note = " [IN-PLACE REWRITE CHURN]" if metrics["in_place_churn_detected"] else ""
            print(
                f"Watch Dir:      net growth={growth_mb:.3f} MB | "
                f"amplification={amp_str}{churn_note}"
            )
            for hf in metrics["hot_churn_files"][:5]:
                print(
                    f"  HOT FILE: {hf['file']}  mtime_ticks={hf['mtime_ticks']}  "
                    f"size={hf['after_bytes']} B (delta {hf['size_delta_bytes']:+d} B)"
                )
        if violations:
            print("\n--- Budget Violations ---")
            for v in violations:
                print(f"  FAIL: {v}")

    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())
