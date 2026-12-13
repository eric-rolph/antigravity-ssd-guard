#!/usr/bin/env python3
"""Antigravity SSD Guard — LogProgress Patch Verification Probe.

Verifies whether the currently installed Antigravity version still suffers from
full-file rewriting on every background-task output tick (forum #208954), or if
Google has patched LogProgress to incremental append (O_APPEND).

Modes:
  --passive   (default) Watch any currently active task-*.log vs language_server
              write_bytes for --duration seconds (zero writes by this script).
  --trickle   Emit a small 1 MB burst followed by 2 bytes/sec for --duration s
              (run via run_command with WaitMsBeforeAsync=500 & `# ssd-guard-ok`;
              total SSD cost even if unpatched is only ~10-12 MB).
  --measure   Run synchronously right after launching `--trickle` in the
              background; compares language_server write_bytes delta against the
              ~10 B trickle growth and prints PATCHED / UNPATCHED / INCONCLUSIVE.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
import time

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import ssd_audit  # noqa: E402


def run_trickle(burst_kb: int, duration_sec: int) -> int:
    """Emit a small initial burst then 2 bytes/sec so LogProgress is exercised."""
    line = ("X" * 1023) + "\n"
    sys.stdout.write(f"[ssd_patch_check] trickle start burst={burst_kb}KB duration={duration_sec}s\n")
    for _ in range(max(1, burst_kb)):
        sys.stdout.write(line)
    sys.stdout.flush()

    for i in range(max(1, duration_sec)):
        time.sleep(1.0)
        sys.stdout.write(".\n")
        sys.stdout.flush()
    sys.stdout.write("[ssd_patch_check] trickle done\n")
    sys.stdout.flush()
    return 0


def classify_watch(
    watch: dict,
    ls_procs: list[dict],
    min_active_log_bytes: int,
) -> dict:
    versions = sorted({str(p.get("version") or "unknown") for p in ls_procs})
    ls_delta = watch.get("total_ls_write_delta_bytes")
    grown = watch.get("grown_logs") or []
    dur = float(watch.get("watch_seconds") or 1.0)
    total_growth = int(watch.get("total_log_growth_bytes") or 0)

    if ls_delta is None:
        return {
            "verdict": "UNSUPPORTED_IO_COUNTER",
            "versions": versions,
            "reason": (
                "Per-process write_bytes counters could not be read automatically on this OS. "
                "On macOS, run `sudo fs_usage -w -f filesys language_server` or monitor "
                "Activity Monitor Disk Bytes Written during `--trickle`."
            ),
            "watch": watch,
        }

    if not grown:
        return {
            "verdict": "NO_ACTIVE_TASK",
            "versions": versions,
            "reason": (
                "No task-*.log grew during the observation window. To actively test this "
                "Antigravity build (burns ~10 MB total if unpatched), launch `--trickle` in "
                "a background run_command (`WaitMsBeforeAsync: 500`, comment `# ssd-guard-ok`) "
                "and immediately run `--measure` synchronously."
            ),
            "watch": watch,
        }

    largest_growing = grown[0]
    log_sz = int(largest_growing["after_bytes"])
    log_delta = int(largest_growing["delta_bytes"])

    # Expected rewrite floor if full-buffer overwrite happens ~1x/sec for dur seconds:
    # Even conservatively (>= 40% of theoretical full rewrite per tick while log growth is tiny)
    expected_full_rewrite = log_sz * max(1.0, dur - 1.5)

    if log_sz >= min_active_log_bytes and log_delta < (log_sz * 0.1):
        if ls_delta >= max(512 * 1024, 0.35 * expected_full_rewrite):
            verdict = "UNPATCHED"
            reason = (
                f"Full-file rewrite CONFIRMED on Antigravity {', '.join(versions)}: "
                f"active task log ({log_sz / (1024*1024):.2f} MB) grew by only {total_growth} B "
                f"in {dur:.1f}s, yet language_server wrote {ls_delta / (1024*1024):.2f} MB "
                f"(~{watch.get('amplification_ratio')}x amplification). Keep `ssd-guard` enabled!"
            )
        elif ls_delta <= max(256 * 1024, total_growth * 20):
            verdict = "PATCHED"
            reason = (
                f"Incremental append CONFIRMED on Antigravity {', '.join(versions)}: "
                f"active task log ({log_sz / (1024*1024):.2f} MB) grew by {total_growth} B "
                f"in {dur:.1f}s and language_server wrote only {ls_delta / 1024:.1f} KB. "
                "You can safely disable or uninstall `ssd-guard`."
            )
        else:
            verdict = "INCONCLUSIVE"
            reason = (
                f"Intermediate write volume ({ls_delta / (1024*1024):.2f} MB for {total_growth} B "
                f"log growth across {len(grown)} growing log(s)). Re-run when no other "
                "conversations have active background tasks."
            )
    else:
        verdict = "INCONCLUSIVE"
        reason = (
            f"Active log size ({log_sz / (1024*1024):.2f} MB) was below probe threshold "
            f"({min_active_log_bytes / (1024*1024):.2f} MB) or still bursting (+{log_delta} B). "
            "Use `--trickle` + `--measure` for a clean controlled test."
        )

    return {
        "verdict": verdict,
        "versions": versions,
        "reason": reason,
        "watch": watch,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify whether the installed Antigravity version still has the LogProgress SSD rewrite bug."
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--passive",
        action="store_true",
        help="Passively watch active task logs vs language_server writes (default).",
    )
    mode.add_argument(
        "--trickle",
        action="store_true",
        help="Emit a ~1 MB burst then 2 B/s trickle for controlled patch verification.",
    )
    mode.add_argument(
        "--measure",
        action="store_true",
        help="Wait briefly for burst to settle, then measure live trickle amplification.",
    )
    parser.add_argument(
        "--burst-kb",
        type=int,
        default=1024,
        help="Initial burst size in KB for --trickle (default: 1024 = 1 MB).",
    )
    parser.add_argument(
        "--duration",
        type=int,
        default=6,
        help="Observation/trickle duration in seconds (default: 6; use 12 for --trickle).",
    )
    parser.add_argument(
        "--settle",
        type=float,
        default=2.0,
        help="Seconds to wait before measuring in --measure mode so burst finishes (default: 2.0).",
    )
    parser.add_argument("--json", action="store_true", help="Emit JSON output.")
    args = parser.parse_args()

    if args.trickle:
        dur = args.duration if args.duration != 6 else 12
        return run_trickle(args.burst_kb, dur)

    if args.measure and args.settle > 0:
        time.sleep(args.settle)

    roots = ssd_audit.discover_brain_roots()
    ls_procs = ssd_audit.discover_language_servers()
    watch = ssd_audit.run_watch(roots, ls_procs, float(args.duration), 120.0)
    min_sz = 512 * 1024 if args.measure else 256 * 1024
    result = classify_watch(watch, ls_procs, min_active_log_bytes=min_sz)

    if args.json:
        print(json.dumps(result, indent=2))
        return 0

    print(f"=== Antigravity LogProgress Patch Check: {result['verdict']} ===")
    print(f"Detected language_server version(s): {', '.join(result['versions']) or 'none'}")
    print(result["reason"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
