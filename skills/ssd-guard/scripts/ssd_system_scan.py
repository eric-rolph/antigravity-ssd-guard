#!/usr/bin/env python3
r"""Antigravity SSD Guard — System-Wide SSD Write-Amplification & Thrasher Scanner.

Read-only, zero-dependency (Python 3.10+ stdlib) host scanner that catches
background SSD thrashers beyond Antigravity — including Intel's Computing
Improvement Program (`esrv_svc.exe` / `ESRV_SVC_QUEENCREEK`, TechSpot #115168)
and any other daemon/database service doing unbatched small-block rewrites.

Features:
- Known-offender fingerprint checks (zero elevation):
    * Intel Computing Improvement Program (`esrv_svc.exe`, `ESRV_SVC_QUEENCREEK`,
      `Intel\\SUR\\QUEENCREEK\\intermediate_data\\*.db`)
    * Unpatched Google Antigravity `language_server` (<= 2.40.0, 2.41.0)
- Live multi-process write-rate & small-block thrashing sampler (`--watch N`):
    * Linux: true storage-layer `/proc/<pid>/io` (`write_bytes`, `wchar`, `syscw`)
    * Windows: `Win32_Process` + fast Win32 `GetProcessIoCounters` delta sampling,
      annotated with `[IPC-included]` for Chromium/Electron apps plus physical
      `\LogicalDisk(_Total)\Disk Write Bytes/sec` context
    * macOS: process inventory + `fs_usage` forensic guidance
- Directory hot-file churn detector (`--watch-dir <path>`):
    * Flags files whose `mtime` ticks repeatedly while size barely changes
      (the shared fingerprint of both SQLite 4 KB page churn and full-file rewrites).
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import time
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import ssd_audit  # noqa: E402

# Chromium/Electron processes whose Windows WriteTransferCount includes heavy Mojo IPC
WIN_IPC_HEAVY_NAMES = frozenset(
    {
        "chrome.exe",
        "msedge.exe",
        "brave.exe",
        "firefox.exe",
        "antigravity.exe",
        "code.exe",
        "cursor.exe",
        "windsurf.exe",
        "chatgpt.exe",
        "claude.exe",
        "codex.exe",
        "discord.exe",
        "slack.exe",
        "teams.exe",
        "ms-teams.exe",
        "spotify.exe",
        "steamwebhelper.exe",
        "electron.exe",
        "explorer.exe",
    }
)

SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)")


def parse_semver(ver: str) -> tuple[int, int, int] | None:
    m = SEMVER_RE.match(ver.strip())
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)))


def is_antigravity_version_unpatched(version: str) -> bool | None:
    """Return True if version is known unpatched, False if patched, None if unknown."""
    sv = parse_semver(version)
    if sv is None:
        return None
    # Desktop App 2.x: fixed in 2.40.1 and 2.41.1+ (2.41.0 missed cherry-pick)
    if sv[0] == 2:
        if sv <= (2, 40, 0) or sv == (2, 41, 0):
            return True
        return False
    # CLI agy 1.x: fixed in 1.5.31+
    if sv[0] == 1:
        return sv <= (1, 5, 30)
    return None


def _snapshot_all_processes(proc_root: Path = Path("/proc")) -> dict[int, dict[str, Any]]:
    """Snapshot PID -> {pid, name, write_bytes, write_ops, read_bytes, cmdline}."""
    system = platform.system()
    procs: dict[int, dict[str, Any]] = {}

    if system == "Windows":
        ps_cmd = (
            "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | "
            "Select-Object ProcessId, Name, WriteTransferCount, WriteOperationCount, "
            "ReadTransferCount | ConvertTo-Json -Compress"
        )
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            raw = (res.stdout or "").strip()
            if raw:
                parsed = json.loads(raw)
                items = parsed if isinstance(parsed, list) else [parsed]
                for it in items:
                    if not isinstance(it, dict):
                        continue
                    pid = int(it.get("ProcessId") or 0)
                    if pid <= 0:
                        continue
                    procs[pid] = {
                        "pid": pid,
                        "name": str(it.get("Name") or ""),
                        "write_bytes": int(it.get("WriteTransferCount") or 0),
                        "write_ops": int(it.get("WriteOperationCount") or 0),
                        "read_bytes": int(it.get("ReadTransferCount") or 0),
                    }
        except Exception:
            pass
    elif system == "Linux":
        try:
            with os.scandir(proc_root) as it:
                for entry in it:
                    if not entry.name.isdigit() or not entry.is_dir(follow_symlinks=False):
                        continue
                    pid = int(entry.name)
                    io = ssd_audit.get_process_io_counters_fast(pid, proc_root=proc_root)
                    if io is None:
                        continue
                    try:
                        name = (
                            Path(entry.path, "comm")
                            .read_text(encoding="utf-8", errors="replace")
                            .strip()
                        )
                    except OSError:
                        name = str(pid)
                    procs[pid] = {
                        "pid": pid,
                        "name": name,
                        "write_bytes": io.get("write_bytes", 0),
                        "wchar": io.get("wchar", 0),
                        "write_ops": io.get("write_ops", 0),
                        "read_bytes": io.get("read_bytes", 0),
                    }
        except OSError:
            pass
    elif system == "Darwin":
        try:
            res = subprocess.run(
                ["ps", "-eo", "pid,comm"],
                capture_output=True,
                text=True,
                timeout=5,
                check=False,
            )
            for line in (res.stdout or "").splitlines()[1:]:
                parts = line.strip().split(None, 1)
                if len(parts) == 2 and parts[0].isdigit():
                    pid = int(parts[0])
                    name = parts[1].rsplit("/", 1)[-1]
                    procs[pid] = {
                        "pid": pid,
                        "name": name,
                        "write_bytes": -1,
                        "write_ops": -1,
                        "read_bytes": -1,
                    }
        except Exception:
            pass
    return procs


def _resample_processes_fast(
    snap0: dict[int, dict[str, Any]], proc_root: Path = Path("/proc")
) -> dict[int, dict[str, Any]]:
    """Fast second snapshot using direct Win32 ctypes / Linux /proc without re-spawning PowerShell."""
    system = platform.system()
    if system == "Windows":
        snap1: dict[int, dict[str, Any]] = {}
        for pid, p0 in snap0.items():
            io = ssd_audit.get_process_io_counters_fast(pid)
            if io is None:
                continue
            snap1[pid] = {
                "pid": pid,
                "name": p0["name"],
                "write_bytes": io.get("write_bytes", 0),
                "write_ops": io.get("write_ops", 0),
                "read_bytes": io.get("read_bytes", 0),
            }
        return snap1
    return _snapshot_all_processes(proc_root=proc_root)


def _sample_windows_physical_disk_write_bps() -> float | None:
    """Read true Windows physical disk write bytes/sec via LogicalDisk perf counter."""
    if platform.system() != "Windows":
        return None
    ps_cmd = (
        "(Get-Counter '\\LogicalDisk(_Total)\\Disk Write Bytes/sec' "
        "-MaxSamples 1 -ErrorAction SilentlyContinue)."
        "CounterSamples[0].CookedValue"
    )
    try:
        res = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
        raw = (res.stdout or "").strip()
        if not raw:
            return None
        return float(raw)
    except Exception:
        return None


def check_known_offenders(
    procs: dict[int, dict[str, Any]],
    ls_procs: list[dict[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Detect known SSD write-amplification offenders without requiring elevation."""
    alerts: list[dict[str, Any]] = []
    system = platform.system()

    # 1. Intel Computing Improvement Program (CIP) — esrv_svc.exe / ESRV_SVC_QUEENCREEK
    esrv_procs = [
        p for p in procs.values() if "esrv_svc" in p.get("name", "").lower()
    ]
    intel_sur_paths = []
    if system == "Windows":
        candidate_dirs = [
            Path(r"C:\Windows\System32\config\systemprofile\AppData\Local\Intel\SUR\QUEENCREEK\intermediate_data"),
            Path(r"C:\Windows\System32\config\systemprofile\AppData\Local\Intel\SUR"),
            Path(r"C:\ProgramData\Intel\SUR"),
        ]
        for d in candidate_dirs:
            try:
                if d.exists():
                    intel_sur_paths.append(str(d))
            except OSError:
                continue

        # Check Windows service even if process is temporarily stopped
        esrv_svc_status = ""
        try:
            res = subprocess.run(
                [
                    "powershell",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    "Get-Service -Name '*ESRV*' -ErrorAction SilentlyContinue | "
                    "Select-Object Name, Status, StartType | ConvertTo-Json -Compress",
                ],
                capture_output=True,
                text=True,
                timeout=8,
                check=False,
            )
            esrv_svc_status = (res.stdout or "").strip()
        except Exception:
            esrv_svc_status = ""

        if esrv_procs or esrv_svc_status or intel_sur_paths:
            alerts.append(
                {
                    "id": "INTEL_CIP_ESRV",
                    "severity": "high",
                    "title": "Intel Computing Improvement Program (esrv_svc.exe / ESRV_SVC_QUEENCREEK) detected",
                    "evidence": {
                        "running_pids": [p["pid"] for p in esrv_procs],
                        "service_detected": bool(esrv_svc_status),
                        "sur_paths_present": intel_sur_paths,
                    },
                    "why": (
                        "Optional Intel telemetry service documented writing ~11.5 GB/day via "
                        "unbatched 4 KB SQLite commits to small (~97 MB) databases (~82x amplification)."
                    ),
                    "remediation": (
                        "Optional telemetry — safe to remove via Windows Settings -> Apps -> "
                        "Installed apps -> Intel Computing Improvement Program -> Uninstall "
                        "(core Intel drivers remain intact)."
                    ),
                }
            )

    # 2. Unpatched Antigravity language_server
    if ls_procs is None:
        ls_procs = ssd_audit.discover_language_servers()
    for lp in ls_procs:
        ver = str(lp.get("version") or "unknown")
        if is_antigravity_version_unpatched(ver) is True:
            alerts.append(
                {
                    "id": "ANTIGRAVITY_UNPATCHED_LOGPROGRESS",
                    "severity": "high",
                    "title": f"Unpatched Antigravity language_server ({ver}, PID {lp.get('pid')}) detected",
                    "evidence": lp,
                    "why": (
                        "Versions <= 2.40.0 (and interim 2.41.0) or CLI <= 1.5.30 rewrite entire "
                        "task-*.log buffers once per second on new output (O(T^2) SSD wear)."
                    ),
                    "remediation": (
                        "Update Antigravity Desktop to v2.41.1+ (or CLI `agy update` to v1.5.31+), "
                        "fully restart running sessions, and verify with `ssd_patch_check.py`."
                    ),
                }
            )

    # 3. High cumulative small-block write ops on Windows SearchIndexer (advisory only)
    for p in procs.values():
        if p.get("name", "").lower() == "searchindexer.exe":
            wb = p.get("write_bytes", 0)
            ops = p.get("write_ops", 0)
            if wb > 0 and ops >= 20_000_000:
                avg_kb = (wb / ops) / 1024.0
                if avg_kb <= 6.0:
                    alerts.append(
                        {
                            "id": "WIN_SEARCH_INDEXER_CHURN",
                            "severity": "info",
                            "title": "Windows SearchIndexer.exe shows heavy cumulative small-block index churn",
                            "evidence": {
                                "pid": p["pid"],
                                "cumulative_write_gb": round(wb / (1024**3), 2),
                                "write_ops_millions": round(ops / 1e6, 2),
                                "avg_kb_per_op": round(avg_kb, 2),
                            },
                            "why": (
                                "Core Windows indexing service — not bloatware, but indexing volatile "
                                "developer folders (node_modules, .venv, .git, build outputs) drives "
                                "continuous 2-4 KB index updates."
                            ),
                            "remediation": (
                                "Optional tuning: exclude heavy build/repo folders in Windows "
                                "Settings -> Privacy & security -> Searching Windows -> Excluded folders."
                            ),
                        }
                    )

    return alerts


def compute_process_deltas(
    snap0: dict[int, dict[str, Any]],
    snap1: dict[int, dict[str, Any]],
    elapsed_sec: float,
    system_name: str | None = None,
) -> list[dict[str, Any]]:
    """Compute per-process write rate, avg KB/op, projected GB/day, and thrash flags."""
    sys_name = system_name or platform.system()
    elapsed = max(0.1, elapsed_sec)
    rows: list[dict[str, Any]] = []

    for pid, p1 in snap1.items():
        p0 = snap0.get(pid)
        if p0 is None:
            continue
        wb0, wb1 = p0.get("write_bytes", -1), p1.get("write_bytes", -1)
        if wb0 < 0 or wb1 < 0:
            continue
        d_wb = max(0, wb1 - wb0)
        d_wc = 0
        if "wchar" in p1 and "wchar" in p0:
            d_wc = max(0, p1["wchar"] - p0["wchar"])
        eff_wb = max(d_wb, d_wc) if sys_name == "Linux" else d_wb

        ops0, ops1 = p0.get("write_ops", -1), p1.get("write_ops", -1)
        d_ops = max(0, ops1 - ops0) if (ops0 >= 0 and ops1 >= 0) else None
        if eff_wb == 0 and (d_ops is None or d_ops == 0):
            continue

        name = p1.get("name", str(pid))
        is_ipc_heavy = sys_name == "Windows" and name.lower() in WIN_IPC_HEAVY_NAMES
        bps = eff_wb / elapsed
        proj_gb_day = (bps * 86400.0) / (1024**3)
        ops_sec = (d_ops / elapsed) if d_ops is not None else None
        avg_kb = ((eff_wb / d_ops) / 1024.0) if (d_ops and d_ops > 0) else None

        small_block_thrash = bool(
            not is_ipc_heavy
            and d_ops is not None
            and avg_kb is not None
            and ops_sec is not None
            and avg_kb <= 8.0
            and ops_sec >= 10.0
            and proj_gb_day >= 0.5
        )
        high_write_alert = bool(not is_ipc_heavy and proj_gb_day >= 5.0)

        rows.append(
            {
                "pid": pid,
                "name": name,
                "write_delta_bytes": eff_wb,
                "write_delta_kb": round(eff_wb / 1024.0, 1),
                "write_ops_delta": d_ops,
                "write_ops_per_sec": round(ops_sec, 1) if ops_sec is not None else None,
                "avg_kb_per_op": round(avg_kb, 2) if avg_kb is not None else None,
                "projected_gb_per_day": round(proj_gb_day, 2),
                "ipc_included_note": is_ipc_heavy,
                "small_block_thrash": small_block_thrash,
                "high_write_alert": high_write_alert,
            }
        )

    rows.sort(
        key=lambda r: (
            not r["ipc_included_note"],
            r["small_block_thrash"] or r["high_write_alert"],
            r["write_delta_bytes"],
        ),
        reverse=True,
    )
    return rows


def _snapshot_watch_dirs(dirs: list[Path]) -> dict[str, tuple[int, int]]:
    snap: dict[str, tuple[int, int]] = {}
    for d in dirs:
        if not d.is_dir():
            continue
        for root, _, filenames in os.walk(d):
            for fname in filenames:
                p = Path(root) / fname
                try:
                    if p.is_symlink():
                        continue
                    st = p.stat()
                    snap[str(p)] = (st.st_size, st.st_mtime_ns)
                except OSError:
                    continue
    return snap


def detect_hot_file_churn(
    watch_dirs: list[Path], duration_sec: float, poll_sec: float = 0.5
) -> list[dict[str, Any]]:
    """Detect files whose mtime ticks repeatedly while size barely grows."""
    if not watch_dirs:
        return []
    snap0 = _snapshot_watch_dirs(watch_dirs)
    prev = dict(snap0)
    ticks: dict[str, int] = {}

    deadline = time.perf_counter() + max(1.0, duration_sec)
    while time.perf_counter() < deadline:
        time.sleep(max(0.1, min(poll_sec, deadline - time.perf_counter())))
        cur = _snapshot_watch_dirs(watch_dirs)
        for path_str, (_, mt) in cur.items():
            old = prev.get(path_str)
            if old is not None and mt != old[1]:
                ticks[path_str] = ticks.get(path_str, 0) + 1
        prev = cur

    hot: list[dict[str, Any]] = []
    for path_str, cnt in ticks.items():
        if cnt < 2:
            continue
        sz0 = snap0.get(path_str, (0, 0))[0]
        sz1 = prev.get(path_str, (0, 0))[0]
        delta = sz1 - sz0
        flat_size = sz1 >= 4096 and abs(delta) <= max(4096, int(sz1 * 0.1))
        hot.append(
            {
                "path": path_str,
                "mtime_ticks": cnt,
                "before_bytes": sz0,
                "after_bytes": sz1,
                "size_delta_bytes": delta,
                "flat_size_in_place_churn": flat_size,
            }
        )
    hot.sort(key=lambda h: (h["flat_size_in_place_churn"], h["mtime_ticks"], h["after_bytes"]), reverse=True)
    return hot


def main() -> int:
    parser = argparse.ArgumentParser(
        description="System-wide read-only SSD write-amplification & background thrasher scanner."
    )
    parser.add_argument(
        "--watch",
        type=float,
        default=5.0,
        help="Live observation window in seconds across running processes (default: 5.0; 0 to skip).",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=15,
        help="Number of top live writers to display (default: 15).",
    )
    parser.add_argument(
        "--watch-dir",
        action="append",
        default=[],
        help="Directory to watch for hot-file in-place mtime churn (repeatable).",
    )
    parser.add_argument(
        "--include-ipc",
        action="store_true",
        help="Include Chromium/Electron IPC-heavy processes prominently in Windows live table.",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args()

    system = platform.system()
    watch_dirs = [Path(d).expanduser().resolve() for d in args.watch_dir if Path(d).expanduser().is_dir()]

    snap0 = _snapshot_all_processes()
    known_alerts = check_known_offenders(snap0)

    live_rows: list[dict[str, Any]] = []
    hot_files: list[dict[str, Any]] = []
    actual_watch_sec = 0.0
    phys_disk_gb_day: float | None = None

    if args.watch > 0:
        t0 = time.perf_counter()
        if watch_dirs:
            hot_files = detect_hot_file_churn(watch_dirs, args.watch)
        else:
            time.sleep(max(1.0, args.watch))
        snap1 = _resample_processes_fast(snap0)
        actual_watch_sec = round(time.perf_counter() - t0, 2)
        live_rows = compute_process_deltas(snap0, snap1, actual_watch_sec)
        if system == "Windows":
            bps = _sample_windows_physical_disk_write_bps()
            if bps is not None:
                phys_disk_gb_day = round((bps * 86400.0) / (1024**3), 2)

    if not args.include_ipc and system == "Windows":
        display_rows = [r for r in live_rows if not r["ipc_included_note"]][: args.top]
        ipc_rows = [r for r in live_rows if r["ipc_included_note"]][:5]
    else:
        display_rows = live_rows[: args.top]
        ipc_rows = []

    report = {
        "platform": system,
        "watch_seconds": actual_watch_sec,
        "physical_disk_projected_gb_per_day": phys_disk_gb_day,
        "known_offender_alerts": known_alerts,
        "top_live_writers": display_rows,
        "ipc_heavy_windows_processes": ipc_rows,
        "hot_churn_files": hot_files[:20],
        "forensic_commands": {
            "Windows": "resmon (Disk tab -> Sort by Write B/sec) or elevated ETW / WearWarden for exact per-file physical writes",
            "macOS": "sudo fs_usage -w -f filesys <process>  (or Activity Monitor -> Disk -> Bytes Written)",
            "Linux": "sudo iotop -aoP  or  sudo fatrace -f W",
        },
    }

    if args.json:
        print(json.dumps(report, indent=2))
        return 0

    print("=== Antigravity SSD Guard — System-Wide Host Scan ===")
    print(f"Platform: {system} | Processes scanned: {len(snap0)}")
    if phys_disk_gb_day is not None:
        print(f"True Physical Disk Write Rate (LogicalDisk _Total): ~{phys_disk_gb_day:.2f} GB/day")

    print("\n--- Known SSD-Thrasher Checks ---")
    if not known_alerts:
        print("Clean: Intel CIP (esrv_svc.exe) and unpatched Antigravity builds not detected.")
    for a in known_alerts:
        print(f"[{a['severity'].upper()}] {a['id']}: {a['title']}")
        print(f"  Why: {a['why']}")
        print(f"  Fix: {a['remediation']}")

    if args.watch > 0:
        print(f"\n--- Live Active Writers ({actual_watch_sec}s sample) ---")
        if not display_rows:
            print("(no significant non-IPC process write activity observed)")
        for r in display_rows:
            flags = []
            if r["small_block_thrash"]:
                flags.append("SMALL-BLOCK THRASH")
            if r["high_write_alert"]:
                flags.append("HIGH GB/DAY")
            if r["ipc_included_note"]:
                flags.append("IPC-included")
            flag_str = f"  [{', '.join(flags)}]" if flags else ""
            ops_str = (
                f"{r['write_ops_per_sec']:6.1f} ops/s  avg={r['avg_kb_per_op']:6.2f} KB/op"
                if r["write_ops_per_sec"] is not None and r["avg_kb_per_op"] is not None
                else "ops=n/a"
            )
            print(
                f"PID={r['pid']:<6d} {r['name']:<24s} "
                f"+{r['write_delta_kb']:8.1f} KB  ~{r['projected_gb_per_day']:6.2f} GB/day  "
                f"{ops_str}{flag_str}"
            )
        if ipc_rows:
            print(
                "\n  (Excluded Windows Chromium/Electron IPC-heavy processes from main list; "
                "pass --include-ipc to show them.)"
            )

    if watch_dirs:
        print(f"\n--- Hot-File In-Place Churn ({len(watch_dirs)} watched dir(s)) ---")
        if not hot_files:
            print("(no files ticked mtime >= 2 times during window)")
        for h in hot_files[:10]:
            tag = " [IN-PLACE CHURN]" if h["flat_size_in_place_churn"] else ""
            print(
                f"  ticks={h['mtime_ticks']:<3d} size={h['after_bytes']:>10d} B "
                f"(delta {h['size_delta_bytes']:+d} B)  {h['path']}{tag}"
            )

    print(f"\nForensic per-file disk attribution ({system}): {report['forensic_commands'].get(system, '')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
