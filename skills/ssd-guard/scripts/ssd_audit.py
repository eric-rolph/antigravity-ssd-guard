#!/usr/bin/env python3
"""Antigravity SSD Guard — Task Log Auditor, Live Amplification Watcher & Safe Cleaner.

Fast, cross-platform diagnostic tool for Antigravity's LogProgress full-buffer
rewrite bug (https://discuss.ai.google.dev/t/antigravity-is-about-to-kill-my-ssd/208954).

Safety invariants:
- Default mode is 100% read-only.
- `--clean-stale` defaults to dry-run; `--apply` is required to delete files.
- Cleanup ONLY ever deletes `task-<digits>.log` files inside `.system_generated/tasks/`
  older than `--older-than-hours` (never touches `.db`, `state.vscdb`, or transcripts).
"""
from __future__ import annotations

import argparse
import ctypes
from datetime import datetime
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time
from typing import Any

TASK_LOG_RE = re.compile(r"^task-\d+\.log$")
IDE_VER_RE = re.compile(r"--override_ide_version\s+([^\s\"']+)")


# --- Cross-platform language_server process inspection ---
class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


def get_process_write_bytes_fast(pid: int) -> int | None:
    """Read cumulative write bytes for PID with near-zero overhead."""
    system = platform.system()
    if system == "Windows":
        try:
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            handle = kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
            )
            if not handle:
                return None
            try:
                counters = _IO_COUNTERS()
                ok = kernel32.GetProcessIoCounters(handle, ctypes.byref(counters))
                if ok:
                    return int(counters.WriteTransferCount)
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return None
    elif system == "Linux":
        try:
            io_path = Path(f"/proc/{pid}/io")
            for line in io_path.read_text(encoding="utf-8", errors="replace").splitlines():
                if line.startswith("write_bytes:"):
                    return int(line.split(":", 1)[1].strip())
        except Exception:
            return None
    return None


def discover_language_servers() -> list[dict[str, Any]]:
    """Find running Antigravity language_server processes and their I/O stats."""
    system = platform.system()
    procs: list[dict[str, Any]] = []
    if system == "Windows":
        ps_cmd = (
            "Get-CimInstance Win32_Process -Filter \"Name LIKE 'language_server%'\" "
            "-ErrorAction SilentlyContinue | Select-Object ProcessId, Name, "
            "WriteTransferCount, ReadTransferCount, WriteOperationCount, "
            "CreationDate, CommandLine | ConvertTo-Json -Compress"
        )
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            raw = (res.stdout or "").strip()
            if raw:
                parsed = json.loads(raw)
                items = parsed if isinstance(parsed, list) else [parsed]
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    cmdline = str(it.get("CommandLine") or "")
                    vm = IDE_VER_RE.search(cmdline)
                    procs.append(
                        {
                            "pid": int(it.get("ProcessId") or 0),
                            "name": str(it.get("Name") or ""),
                            "version": vm.group(1) if vm else "unknown",
                            "write_bytes": int(it.get("WriteTransferCount") or 0),
                            "read_bytes": int(it.get("ReadTransferCount") or 0),
                            "write_ops": int(it.get("WriteOperationCount") or 0),
                        }
                    )
        except Exception:
            pass
    elif system == "Linux":
        try:
            for entry in os.scandir("/proc"):
                if not entry.name.isdigit():
                    continue
                pid = int(entry.name)
                try:
                    cmdline = (
                        Path(entry.path, "cmdline")
                        .read_bytes()
                        .replace(b"\x00", b" ")
                        .decode("utf-8", errors="replace")
                    )
                except OSError:
                    continue
                if "language_server" not in cmdline:
                    continue
                vm = IDE_VER_RE.search(cmdline)
                wb = get_process_write_bytes_fast(pid)
                procs.append(
                    {
                        "pid": pid,
                        "name": "language_server",
                        "version": vm.group(1) if vm else "unknown",
                        "write_bytes": wb if wb is not None else -1,
                        "read_bytes": -1,
                        "write_ops": -1,
                    }
                )
        except OSError:
            pass
    elif system == "Darwin":
        try:
            res = subprocess.run(
                ["ps", "-eo", "pid,command"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            for line in (res.stdout or "").splitlines():
                if "language_server" not in line or "ps -eo" in line:
                    continue
                parts = line.strip().split(None, 1)
                if len(parts) == 2 and parts[0].isdigit():
                    vm = IDE_VER_RE.search(parts[1])
                    procs.append(
                        {
                            "pid": int(parts[0]),
                            "name": "language_server",
                            "version": vm.group(1) if vm else "unknown",
                            "write_bytes": -1,
                            "read_bytes": -1,
                            "write_ops": -1,
                        }
                    )
        except Exception:
            pass
    return procs


def discover_brain_roots(explicit: list[str] | None = None) -> list[Path]:
    if explicit:
        return [Path(p).expanduser().resolve() for p in explicit if Path(p).expanduser().is_dir()]
    gemini = Path.home() / ".gemini"
    roots: list[Path] = []
    for sub in ("antigravity", "antigravity-cli", "antigravity-ide"):
        b = gemini / sub / "brain"
        if b.is_dir():
            roots.append(b)
    return roots


def scan_task_logs(brain_roots: list[Path]) -> list[dict[str, Any]]:
    logs: list[dict[str, Any]] = []
    for brain in brain_roots:
        try:
            with os.scandir(brain) as it:
                for conv in it:
                    if not conv.is_dir():
                        continue
                    tdir = Path(conv.path) / ".system_generated" / "tasks"
                    if not tdir.is_dir():
                        continue
                    try:
                        with os.scandir(tdir) as tit:
                            for entry in tit:
                                if not TASK_LOG_RE.match(entry.name):
                                    continue
                                try:
                                    st = entry.stat()
                                except OSError:
                                    continue
                                logs.append(
                                    {
                                        "brain": brain.parent.name,
                                        "conversation_id": conv.name,
                                        "name": entry.name,
                                        "path": entry.path,
                                        "size_bytes": st.st_size,
                                        "mtime": st.st_mtime,
                                    }
                                )
                    except OSError:
                        continue
        except OSError:
            continue
    return logs


def _fmt_mb(n: int) -> str:
    return f"{n / (1024 * 1024):8.2f} MB"


def _fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")


def run_watch(
    brain_roots: list[Path],
    ls_procs: list[dict[str, Any]],
    watch_sec: float,
    active_sec: float,
) -> dict[str, Any]:
    """Measure live task-log growth vs language_server write_bytes delta."""
    now0 = time.time()
    logs0 = scan_task_logs(brain_roots)
    recent0 = {
        l["path"]: l["size_bytes"]
        for l in logs0
        if (now0 - l["mtime"]) <= active_sec
    }
    pids = [p["pid"] for p in ls_procs if p.get("pid", 0) > 0]
    wb0 = {pid: get_process_write_bytes_fast(pid) for pid in pids}

    time.sleep(max(1.0, watch_sec))

    now1 = time.time()
    wb1 = {pid: get_process_write_bytes_fast(pid) for pid in pids}
    logs1 = scan_task_logs(brain_roots)
    recent1 = {
        l["path"]: l["size_bytes"]
        for l in logs1
        if (now1 - l["mtime"]) <= (active_sec + watch_sec + 5.0)
    }

    grown: list[dict[str, Any]] = []
    total_log_growth = 0
    for path, sz1 in recent1.items():
        sz0 = recent0.get(path, 0)
        delta = sz1 - sz0
        if delta > 0:
            total_log_growth += delta
            grown.append(
                {
                    "path": path,
                    "before_bytes": sz0,
                    "after_bytes": sz1,
                    "delta_bytes": delta,
                    "est_gb_per_hr": round(((sz1 / (1024 * 1024)) * 3600.0) / 1024.0, 2),
                }
            )
    grown.sort(key=lambda g: g["after_bytes"], reverse=True)

    ls_deltas: list[dict[str, Any]] = []
    total_ls_delta = 0
    valid_io = False
    for pid in pids:
        b0, b1 = wb0.get(pid), wb1.get(pid)
        if b0 is not None and b1 is not None:
            valid_io = True
            d = max(0, b1 - b0)
            total_ls_delta += d
            ls_deltas.append({"pid": pid, "write_delta_bytes": d})

    amp_ratio: float | None = None
    if valid_io and total_log_growth > 0:
        amp_ratio = round(total_ls_delta / total_log_growth, 1)

    return {
        "watch_seconds": round(now1 - now0, 2),
        "grown_logs": grown,
        "total_log_growth_bytes": total_log_growth,
        "language_server_write_deltas": ls_deltas,
        "total_ls_write_delta_bytes": total_ls_delta if valid_io else None,
        "amplification_ratio": amp_ratio,
    }


def run_clean_stale(
    logs: list[dict[str, Any]],
    min_mb: float,
    older_than_hours: float,
    apply: bool,
) -> dict[str, Any]:
    now = time.time()
    min_bytes = int(min_mb * 1024 * 1024)
    cutoff_sec = older_than_hours * 3600.0

    candidates: list[dict[str, Any]] = []
    for l in logs:
        p = Path(l["path"])
        # Defense-in-depth path safety invariant
        if not TASK_LOG_RE.match(p.name):
            continue
        if p.parent.name != "tasks" or p.parent.parent.name != ".system_generated":
            continue
        if l["size_bytes"] >= min_bytes and (now - l["mtime"]) >= cutoff_sec:
            candidates.append(l)

    candidates.sort(key=lambda x: x["size_bytes"], reverse=True)
    removed = 0
    freed_bytes = 0
    errors: list[str] = []

    if apply:
        for c in candidates:
            try:
                os.remove(c["path"])
                removed += 1
                freed_bytes += c["size_bytes"]
            except OSError as exc:
                errors.append(f"{c['path']}: {exc}")
    else:
        freed_bytes = sum(c["size_bytes"] for c in candidates)

    return {
        "mode": "applied" if apply else "dry_run",
        "min_mb": min_mb,
        "older_than_hours": older_than_hours,
        "candidate_count": len(candidates),
        "removed_count": removed,
        "bytes_reclaimable_or_freed": freed_bytes,
        "candidates_sample": candidates[:20],
        "errors": errors,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit Antigravity task-*.log files, live SSD write amplification, and safely clean stale logs."
    )
    parser.add_argument(
        "--brain-root",
        action="append",
        help="Explicit brain directory to scan (repeatable; defaults to ~/.gemini/antigravity*/brain).",
    )
    parser.add_argument("--top", type=int, default=15, help="Number of largest logs to list (default: 15).")
    parser.add_argument(
        "--active-minutes",
        type=float,
        default=10.0,
        help="Window (minutes) to consider a task log recently active (default: 10).",
    )
    parser.add_argument(
        "--watch",
        type=float,
        default=0.0,
        help="If > 0, sample live language_server write amplification for N seconds (e.g. 4).",
    )
    parser.add_argument(
        "--clean-stale",
        action="store_true",
        help="Find (and with --apply, delete) stale oversized task-*.log files.",
    )
    parser.add_argument(
        "--min-mb",
        type=float,
        default=5.0,
        help="Minimum MB for --clean-stale (default: 5.0).",
    )
    parser.add_argument(
        "--older-than-hours",
        type=float,
        default=24.0,
        help="Minimum age in hours for --clean-stale (default: 24.0).",
    )
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually delete candidate files during --clean-stale (default is dry-run).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args()

    t0 = time.perf_counter()
    roots = discover_brain_roots(args.brain_root)
    logs = scan_task_logs(roots)
    scan_ms = (time.perf_counter() - t0) * 1000.0
    now = time.time()

    total_bytes = sum(l["size_bytes"] for l in logs)
    over_1m = sum(1 for l in logs if l["size_bytes"] >= 1 * 1024 * 1024)
    over_5m = sum(1 for l in logs if l["size_bytes"] >= 5 * 1024 * 1024)
    over_20m = sum(1 for l in logs if l["size_bytes"] >= 20 * 1024 * 1024)

    active_sec = args.active_minutes * 60.0
    active_logs = [l for l in logs if (now - l["mtime"]) <= active_sec]
    active_logs.sort(key=lambda l: (l["size_bytes"], l["mtime"]), reverse=True)

    largest = sorted(logs, key=lambda l: l["size_bytes"], reverse=True)[: max(1, args.top)]
    ls_procs = discover_language_servers()

    watch_res = None
    if args.watch > 0:
        watch_res = run_watch(roots, ls_procs, args.watch, max(active_sec, 120.0))

    clean_res = None
    if args.clean_stale:
        clean_res = run_clean_stale(logs, args.min_mb, args.older_than_hours, args.apply)

    report = {
        "platform": platform.system(),
        "brain_roots": [str(r) for r in roots],
        "scan_ms": round(scan_ms, 1),
        "summary": {
            "total_logs": len(logs),
            "total_mb": round(total_bytes / (1024 * 1024), 2),
            "over_1mb": over_1m,
            "over_5mb": over_5m,
            "over_20mb": over_20m,
            "active_recent_count": len(active_logs),
        },
        "language_servers": ls_procs,
        "active_logs": active_logs[:20],
        "largest_logs": largest,
        "watch": watch_res,
        "clean_stale": clean_res,
    }

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("=== Antigravity SSD Guard Audit ===")
    print(f"Platform: {report['platform']} | Scanned {len(logs)} task logs in {scan_ms:.1f} ms")
    print(
        f"Total size: {report['summary']['total_mb']:.2f} MB | "
        f">=1 MB: {over_1m} | >=5 MB: {over_5m} | >=20 MB: {over_20m}"
    )

    print("\n--- Running language_server Processes ---")
    if not ls_procs:
        print("(none detected)")
    for p in ls_procs:
        wgb = f"{p['write_bytes'] / (1024**3):.2f} GB" if p["write_bytes"] >= 0 else "n/a"
        rgb = f"{p['read_bytes'] / (1024**3):.2f} GB" if p["read_bytes"] >= 0 else "n/a"
        print(
            f"PID={p['pid']}  version={p['version']}  "
            f"WriteTransfer={wgb}  ReadTransfer={rgb}"
        )

    print(f"\n--- Recently Modified Task Logs (last {args.active_minutes:g} min) ---")
    if not active_logs:
        print("(none)")
    for l in active_logs[:15]:
        mb = l["size_bytes"] / (1024 * 1024)
        gb_hr = (mb * 3600.0) / 1024.0
        flag = " [HIGH BURN RISK]" if mb >= 2.0 else ""
        print(
            f"{_fmt_mb(l['size_bytes'])}  {_fmt_ts(l['mtime'])}  "
            f"(~{gb_hr:5.1f} GB/hr if active)  {l['path']}{flag}"
        )

    print(f"\n--- Top {len(largest)} Largest Historical Task Logs ---")
    for l in largest:
        print(f"{_fmt_mb(l['size_bytes'])}  {_fmt_ts(l['mtime'])}  {l['path']}")

    if watch_res is not None:
        print(f"\n--- Live Write-Amplification Watch ({watch_res['watch_seconds']}s) ---")
        ls_d = watch_res["total_ls_write_delta_bytes"]
        ls_str = f"{ls_d / (1024 * 1024):.3f} MB" if ls_d is not None else "n/a"
        print(
            f"language_server write delta: {ls_str} | "
            f"total task-log growth: {watch_res['total_log_growth_bytes']} B | "
            f"amplification ratio: {watch_res['amplification_ratio']}x"
        )
        for g in watch_res["grown_logs"][:10]:
            print(
                f"  GROWING: {g['after_bytes']/(1024*1024):.2f} MB "
                f"(+{g['delta_bytes']} B, ~{g['est_gb_per_hr']} GB/hr)  {g['path']}"
            )
        if not watch_res["grown_logs"]:
            print("  (no task logs grew during the watch window)")

    if clean_res is not None:
        print(f"\n--- Stale Task-Log Cleanup ({clean_res['mode'].upper()}) ---")
        mb_freed = clean_res["bytes_reclaimable_or_freed"] / (1024 * 1024)
        print(
            f"Criteria: >= {clean_res['min_mb']} MB and older than {clean_res['older_than_hours']}h | "
            f"Matches: {clean_res['candidate_count']} | "
            f"{'Freed' if args.apply else 'Reclaimable'}: {mb_freed:.2f} MB"
        )
        if not args.apply and clean_res["candidate_count"] > 0:
            print("Dry-run only. Re-run with `--clean-stale --apply` to delete these inactive task-*.log files.")
        if clean_res["errors"]:
            for err in clean_res["errors"]:
                print(f"  ERROR: {err}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
