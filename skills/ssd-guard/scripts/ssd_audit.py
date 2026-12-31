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
from ctypes import wintypes
from datetime import datetime
import json
import math
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time
from typing import Any

TASK_LOG_RE = re.compile(r"^task-\d+\.log$")
IDE_VER_RE = re.compile(r"--override_ide_version[=\s]+([^\s\"']+)")
LANG_SERVER_EXE_RE = re.compile(
    r"^language_server(?:_[a-z0-9_]+)?(?:\.exe)?$", re.I
)
ANTIGRAVITY_MARKER_RE = re.compile(
    r"(?:antigravity|\bagy\b|--override_ide_version\b)", re.I
)
IDE_NAME_FLAG_RE = re.compile(
    r"--(?:override_ide_name|app_data_dir|ide_name)(?:=|\s+)(\"[^\"]+\"|'[^']+'|\S+)",
    re.I,
)
ANTIGRAVITY_LAUNCH_FLAG_RE = re.compile(
    r"--(?:override_ide_version|override_ide_name|app_data_dir|standalone|cloud_code_endpoint)\b",
    re.I,
)


# --- Cross-platform language_server process inspection ---
class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


_IO_COUNTERS = IO_COUNTERS
_KERNEL32: Any = None


def _configure_kernel32(kernel32: Any) -> Any:
    """Bind explicit Win32 argtypes/restype so 64-bit HANDLEs are never truncated."""
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.GetProcessIoCounters.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(IO_COUNTERS),
    ]
    kernel32.GetProcessIoCounters.restype = wintypes.BOOL
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    return kernel32


def _get_kernel32() -> Any:
    global _KERNEL32
    if _KERNEL32 is None:
        _KERNEL32 = _configure_kernel32(ctypes.WinDLL("kernel32", use_last_error=True))
    return _KERNEL32


def _read_linux_proc_io(
    pid: int, proc_root: Path = Path("/proc")
) -> dict[str, int] | None:
    """Parse /proc/<pid>/io counters (rchar, wchar, syscr, syscw, read_bytes, write_bytes)."""
    try:
        io_path = proc_root / str(int(pid)) / "io"
        parsed: dict[str, int] = {}
        for line in io_path.read_text(encoding="utf-8", errors="replace").splitlines():
            if ":" not in line:
                continue
            key, val = line.split(":", 1)
            key = key.strip()
            try:
                parsed[key] = int(val.strip())
            except ValueError:
                continue
        return parsed or None
    except Exception:
        return None


def _is_antigravity_language_server(exe_name: str, cmdline: str) -> bool:
    """Return True only if executable & args match Antigravity's language_server."""
    exe_base = exe_name.strip().strip("\"'").replace("\\", "/").rsplit("/", 1)[-1]
    if not LANG_SERVER_EXE_RE.match(exe_base):
        return False
    if not cmdline.strip():
        # Elevated Windows process where Win32_Process.CommandLine may be blank
        return True
    for m in IDE_NAME_FLAG_RE.finditer(cmdline):
        val = m.group(1).strip("\"'").lower()
        if "antigravity" not in val and "agy" not in val:
            return False
    return bool(ANTIGRAVITY_MARKER_RE.search(cmdline))


def _extract_macos_exe(cmd_str: str) -> str:
    """Extract executable path/name from `ps -eo pid,command` without matching args."""
    stripped = cmd_str.strip()
    if not stripped:
        return ""
    tok0 = stripped.split(None, 1)[0].strip("\"'")
    tok0_base = tok0.replace("\\", "/").rsplit("/", 1)[-1]
    if LANG_SERVER_EXE_RE.match(tok0_base):
        return tok0
    # Handle install paths containing spaces only when Antigravity launch flags appear
    if ANTIGRAVITY_LAUNCH_FLAG_RE.search(stripped):
        before_flags = re.split(r"\s+--", stripped, maxsplit=1)[0].strip().strip("\"'")
        return before_flags
    return tok0


def get_process_io_counters_fast(
    pid: int, proc_root: Path = Path("/proc")
) -> dict[str, int] | None:
    """Read cumulative process I/O counters (write/read bytes & ops) with minimal overhead."""
    system = platform.system()
    if system == "Windows":
        try:
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            kernel32 = _get_kernel32()
            handle = kernel32.OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid)
            )
            if not handle or handle == ctypes.c_void_p(-1).value:
                return None
            try:
                counters = IO_COUNTERS()
                ok = kernel32.GetProcessIoCounters(handle, ctypes.byref(counters))
                if ok:
                    return {
                        "write_bytes": int(counters.WriteTransferCount),
                        "read_bytes": int(counters.ReadTransferCount),
                        "write_ops": int(counters.WriteOperationCount),
                        "read_ops": int(counters.ReadOperationCount),
                        "other_bytes": int(counters.OtherTransferCount),
                        "other_ops": int(counters.OtherOperationCount),
                    }
            finally:
                kernel32.CloseHandle(handle)
        except Exception:
            return None
    elif system == "Linux":
        io_stats = _read_linux_proc_io(pid, proc_root=proc_root)
        if io_stats is not None:
            return {
                "write_bytes": io_stats.get("write_bytes", 0),
                "read_bytes": io_stats.get("read_bytes", 0),
                "write_ops": io_stats.get("syscw", 0),
                "read_ops": io_stats.get("syscr", 0),
                "wchar": io_stats.get("wchar", 0),
                "rchar": io_stats.get("rchar", 0),
            }
    return None


def get_process_write_bytes_fast(pid: int) -> int | None:
    """Read cumulative write bytes for PID with near-zero overhead."""
    counters = get_process_io_counters_fast(pid)
    if counters is None or "write_bytes" not in counters:
        return None
    return counters["write_bytes"]


def _discover_linux_language_servers(
    proc_root: Path = Path("/proc"),
) -> list[dict[str, Any]]:
    procs: list[dict[str, Any]] = []
    try:
        with os.scandir(proc_root) as it:
            for entry in it:
                if not entry.name.isdigit() or not entry.is_dir(follow_symlinks=False):
                    continue
                pid = int(entry.name)
                try:
                    raw_cmd = Path(entry.path, "cmdline").read_bytes()
                except OSError:
                    continue
                argv = [
                    a.decode("utf-8", errors="replace")
                    for a in raw_cmd.split(b"\x00")
                    if a
                ]
                if not argv:
                    continue
                cmdline = " ".join(argv)
                if not _is_antigravity_language_server(argv[0], cmdline):
                    continue
                exe_base = argv[0].replace("\\", "/").rsplit("/", 1)[-1]
                vm = IDE_VER_RE.search(cmdline)
                io_stats = _read_linux_proc_io(pid, proc_root=proc_root)
                wb = io_stats.get("write_bytes", -1) if io_stats else -1
                wc = io_stats.get("wchar", -1) if io_stats else -1
                rb = io_stats.get("read_bytes", -1) if io_stats else -1
                rc_char = io_stats.get("rchar", -1) if io_stats else -1
                w_ops = io_stats.get("syscw", -1) if io_stats else -1
                procs.append(
                    {
                        "pid": pid,
                        "name": exe_base,
                        "version": vm.group(1) if vm else "unknown",
                        "write_bytes": wb,
                        "wchar": wc,
                        "read_bytes": rb,
                        "rchar": rc_char,
                        "write_ops": w_ops,
                    }
                )
    except OSError:
        pass
    return procs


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
                    name = str(it.get("Name") or "")
                    cmdline = str(it.get("CommandLine") or "")
                    if not _is_antigravity_language_server(name, cmdline):
                        continue
                    vm = IDE_VER_RE.search(cmdline)
                    procs.append(
                        {
                            "pid": int(it.get("ProcessId") or 0),
                            "name": name,
                            "version": vm.group(1) if vm else "unknown",
                            "write_bytes": int(it.get("WriteTransferCount") or 0),
                            "read_bytes": int(it.get("ReadTransferCount") or 0),
                            "write_ops": int(it.get("WriteOperationCount") or 0),
                        }
                    )
        except Exception:
            pass
    elif system == "Linux":
        return _discover_linux_language_servers()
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
                parts = line.strip().split(None, 1)
                if len(parts) != 2 or not parts[0].isdigit():
                    continue
                cmd_str = parts[1]
                exe_token = _extract_macos_exe(cmd_str)
                if not _is_antigravity_language_server(exe_token, cmd_str):
                    continue
                exe_base = exe_token.replace("\\", "/").rsplit("/", 1)[-1]
                vm = IDE_VER_RE.search(cmd_str)
                procs.append(
                    {
                        "pid": int(parts[0]),
                        "name": exe_base,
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
                    if not conv.is_dir(follow_symlinks=False):
                        continue
                    sys_gen = Path(conv.path) / ".system_generated"
                    if sys_gen.is_symlink() or not sys_gen.is_dir():
                        continue
                    tdir = sys_gen / "tasks"
                    if tdir.is_symlink() or not tdir.is_dir():
                        continue
                    try:
                        with os.scandir(tdir) as tit:
                            for entry in tit:
                                if not TASK_LOG_RE.match(entry.name):
                                    continue
                                if not entry.is_file(follow_symlinks=False):
                                    continue
                                try:
                                    st = entry.stat(follow_symlinks=False)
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
    active_sec: float = 120.0,
) -> dict[str, Any]:
    """Measure live task-log growth vs language_server write_bytes delta."""
    _ = active_sec  # preserved for signature compatibility; snapshot covers all logs at t0
    is_linux = platform.system() == "Linux"
    now0 = time.time()
    logs0 = scan_task_logs(brain_roots)
    sizes0 = {l["path"]: l["size_bytes"] for l in logs0}
    pids = [p["pid"] for p in ls_procs if p.get("pid", 0) > 0]
    wb0 = {pid: get_process_write_bytes_fast(pid) for pid in pids}
    wc0 = (
        {
            pid: (io.get("wchar") if (io := _read_linux_proc_io(pid)) else None)
            for pid in pids
        }
        if is_linux
        else {}
    )

    time.sleep(max(1.0, watch_sec))

    now1 = time.time()
    wb1 = {pid: get_process_write_bytes_fast(pid) for pid in pids}
    wc1 = (
        {
            pid: (io.get("wchar") if (io := _read_linux_proc_io(pid)) else None)
            for pid in pids
        }
        if is_linux
        else {}
    )
    logs1 = scan_task_logs(brain_roots)

    grown: list[dict[str, Any]] = []
    total_log_growth = 0
    for l in logs1:
        path = l["path"]
        sz1 = l["size_bytes"]
        sz0 = sizes0.get(path, 0)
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
    total_disk_delta = 0
    total_wchar_delta = 0
    has_linux_wchar = False
    valid_io = False
    for pid in pids:
        b0, b1 = wb0.get(pid), wb1.get(pid)
        c0, c1 = wc0.get(pid), wc1.get(pid)
        d_wb = max(0, b1 - b0) if (b0 is not None and b1 is not None) else None
        d_wc = max(0, c1 - c0) if (c0 is not None and c1 is not None) else None
        if d_wb is not None or d_wc is not None:
            valid_io = True
            d = max(d_wb or 0, d_wc or 0)
            total_ls_delta += d
            delta_entry: dict[str, Any] = {"pid": pid, "write_delta_bytes": d}
            if d_wb is not None:
                total_disk_delta += d_wb
                delta_entry["write_bytes_delta"] = d_wb
            if d_wc is not None:
                has_linux_wchar = True
                total_wchar_delta += d_wc
                delta_entry["wchar_delta"] = d_wc
            ls_deltas.append(delta_entry)

    amp_ratio: float | None = None
    if valid_io and total_log_growth > 0:
        amp_ratio = round(total_ls_delta / total_log_growth, 1)

    res: dict[str, Any] = {
        "watch_seconds": round(now1 - now0, 2),
        "grown_logs": grown,
        "total_log_growth_bytes": total_log_growth,
        "language_server_write_deltas": ls_deltas,
        "total_ls_write_delta_bytes": total_ls_delta if valid_io else None,
        "amplification_ratio": amp_ratio,
    }
    if has_linux_wchar:
        res["total_ls_disk_write_delta_bytes"] = total_disk_delta
        res["total_ls_wchar_delta_bytes"] = total_wchar_delta
    return res


def run_clean_stale(
    logs: list[dict[str, Any]],
    min_mb: float,
    older_than_hours: float,
    apply: bool,
) -> dict[str, Any]:
    if not (math.isfinite(min_mb) and min_mb >= 0):
        raise ValueError("min_mb must be a finite number >= 0")
    if not (math.isfinite(older_than_hours) and older_than_hours >= 0):
        raise ValueError("older_than_hours must be a finite number >= 0")
    if apply and older_than_hours <= 0:
        raise ValueError("older_than_hours must be > 0 when apply=True")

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
        if p.is_symlink():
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

    if args.clean_stale:
        if not (math.isfinite(args.min_mb) and args.min_mb >= 0):
            parser.error("--min-mb must be >= 0")
        if not (math.isfinite(args.older_than_hours) and args.older_than_hours >= 0):
            parser.error("--older-than-hours must be >= 0")
        if args.apply and args.older_than_hours <= 0:
            parser.error("--older-than-hours must be > 0 when using --clean-stale --apply")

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
        wc_str = ""
        if p.get("wchar", -1) >= 0:
            wc_str = f"  wchar={p['wchar'] / (1024**3):.2f} GB"
        print(
            f"PID={p['pid']}  version={p['version']}  "
            f"WriteTransfer={wgb}  ReadTransfer={rgb}{wc_str}"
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
        linux_detail = ""
        if watch_res.get("total_ls_wchar_delta_bytes") is not None:
            wc_mb = watch_res["total_ls_wchar_delta_bytes"] / (1024 * 1024)
            wb_mb = watch_res.get("total_ls_disk_write_delta_bytes", 0) / (1024 * 1024)
            linux_detail = f" (wchar={wc_mb:.3f} MB, write_bytes={wb_mb:.3f} MB)"
        print(
            f"language_server write delta: {ls_str}{linux_detail} | "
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
