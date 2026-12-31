---
name: ssd-guard
description: >-
  Prevent and diagnose SSD write amplification across both code you build and
  apps running on your machine: static code audit for unbatched SQLite commits
  and loop file overwrites (SSD001-SSD005), runtime I/O benchmark with CI write
  budgets, system-wide host scanner for thrashers like Intel CIP (esrv_svc.exe),
  plus Antigravity task-*.log auditing, O(1)-stdout wrapping, and patch checks.
  Use when the user mentions SSD wear, disk writes, write amplification, SQLite
  WAL/batching, Intel CIP/esrv_svc, bloated task logs, or profiling disk I/O.
---

# Antigravity SSD Guard

Protects NVMe/SSD lifespan across three pillars: **(1) coding-time static linting** (`SSD001–SSD005`), **(2) runtime app I/O benchmarking**, and **(3) system-wide & Antigravity host diagnostics**.

Scripts live in `./scripts/` (`~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/`). *(On Windows, substitute `python` for `python3`.)*

## Quick Start

```bash
# 1. Static code audit (Python AST + JS/TS/Go/Rust) for loop overwrites & unbatched SQLite
python3 ~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_code_audit.py .

# 2. Runtime I/O benchmark & CI write-budget gate for any app/daemon
python3 ~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_io_bench.py --duration 15 --watch-dir ./data --max-gb-per-day 1.0 -- python3 app.py

# 3. System-wide read-only scan for background SSD thrashers (Intel CIP esrv_svc, SearchIndexer, etc.)
python3 ~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_system_scan.py --watch 5

# 4. Antigravity task-log audit + live amplification check
python3 ~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_audit.py --watch 4
```

## Workflows

### 1. Audit Code for Accidental Write-Amplification Bugs
- Run [ssd_code_audit.py](./scripts/ssd_code_audit.py) across a repo, specific file, or `--diff` / `--staged` changes.
- Catches `SSD001` (full-file overwrite in loop/timer), `SSD002` (unbatched SQLite `commit()` in loop — Intel CIP pattern), `SSD003` (persistent SQLite missing `WAL` or `VACUUM` in loop), `SSD004` (`fsync` in loop), and `SSD005` (unrotated daemon `FileHandler`).
- Pass `--fail-on high` in CI; suppress intentional lines with `# ssd-guard-ignore` / `// ssd-guard-ignore`.

### 2. Profile an App or Daemon Before Shipping
- Run [ssd_io_bench.py](./scripts/ssd_io_bench.py) with `--watch-dir <data_dir>` and optional `--duration N` for daemons.
- Measures process write bytes, write-op count, avg KB/op (flags `<= 8 KB/op` small-block thrashing), write-amplification ratio, hot-file `mtime` churn, and projected GB/day.
- Gate CI regressions with `--max-gb-per-day`, `--max-write-mb`, `--max-amp`, or `--fail-on-small-block-thrash`.

### 3. Scan the Host for Third-Party SSD Thrashers
- Run [ssd_system_scan.py](./scripts/ssd_system_scan.py) with `--watch 5` (and optional `--watch-dir <path>`).
- Flags known offenders (Intel Computing Improvement Program `esrv_svc.exe` / `ESRV_SVC_QUEENCREEK`, unpatched Antigravity `language_server`, heavy Windows SearchIndexer churn) and ranks live writers while distinguishing Windows IPC-heavy Chromium/Electron apps.

### 4. Wrap Verbose Commands & Clean Stale Antigravity Logs
- Wrap noisy jobs or recursive searches via [ssd_safe_run.py](./scripts/ssd_safe_run.py) (`--log scratch/job.log` or `--cap-bytes 65536 --max-line-chars 300`).
- Dry-run clean inactive `task-*.log` files via [ssd_audit.py](./scripts/ssd_audit.py) `--clean-stale --min-mb 5 --older-than-hours 24` (add `--apply` after confirmation; never delete `conversations/*.db`, `state.vscdb`, or `transcript.jsonl`).

### 5. Verify Antigravity `LogProgress` Patch Status
- Google fixed `LogProgress` in Desktop App **v2.40.1 / v2.41.1+** and CLI **`agy` v1.5.31+**.
- Verify a live session with [ssd_patch_check.py](./scripts/ssd_patch_check.py) (`--passive --duration 5` or controlled `--trickle` + `--measure`).

## Reference

See [REFERENCE.md](./REFERENCE.md) for rule definitions (`SSD001–SSD005`), write-amplification math, Intel CIP vs Antigravity anatomy, hook architecture, and OS counter notes.
