# Changelog

All notable changes to **Antigravity SSD Guard** are documented in this file.

## [2.0.0] - 2026-12-30

### Added — Evergreen SSD Write-Amplification Protection (Code, CI & Host)
Evolved from a single-bug Antigravity workaround into a three-pillar SSD write-amplification protection suite preventing both full-file rewrite loops (Antigravity `LogProgress` pattern) and high-frequency unbatched SQLite/DB page thrashing (Intel Computing Improvement Program `esrv_svc.exe` pattern, TechSpot #115168):

- **Pillar 1 — Coding-Time Prevention (`ssd_code_audit.py` & upgraded `rules/AGENTS.md`)**:
  - Added zero-dependency static code analyzer (`skills/ssd-guard/scripts/ssd_code_audit.py`) using Python `ast` (with loop-variable path-variance checks to avoid false positives) plus structural scanners for **JavaScript/TypeScript, Go, and Rust**.
  - Detects five rules: `SSD001` (full-file overwrite in loop/timer), `SSD002` (unbatched SQLite `commit()` / per-row writes in loops), `SSD003` (persistent SQLite missing `PRAGMA journal_mode=WAL`, or `VACUUM` in loop), `SSD004` (`fsync`/`sync_all` in loop), and `SSD005` (unrotated daemon `logging.FileHandler`).
  - Supports `--diff`, `--staged`, `--fail-on high|medium`, `--json`, and inline `# ssd-guard-ignore` / `// ssd-guard-ignore` directives.
  - Upgraded always-on `rules/AGENTS.md` with concrete SSD-safe persistence guardrails for all apps, daemons, and SQLite stores authored in Antigravity.
- **Pillar 2 — Runtime Write-Amplification Profiler & CI Gate (`ssd_io_bench.py`)**:
  - Profiles any local app, daemon, or integration test for `--duration N` seconds (or until exit), measuring lifetime write bytes, write-op count, average KB/op, small-block thrashing (`<= 8 KB/op` at `>= 10 ops/s`), `--watch-dir` amplification ratio, hot-file `mtime` churn, and projected GB/day.
  - Holds explicit Win32 `PROCESS_QUERY_LIMITED_INFORMATION` handles across child exit on Windows, samples `/proc/<pid>/io` across descendant trees on Linux, and uses `os.wait4` `ru_oublock` on macOS/POSIX.
  - Supports automated CI regression gates (`--max-gb-per-day`, `--max-write-mb`, `--max-amp`, `--fail-on-small-block-thrash`).
- **Pillar 3 — System-Wide Host Thrasher Scanner (`ssd_system_scan.py`)**:
  - Read-only cross-platform scanner detecting known third-party SSD thrashers without elevation: **Intel Computing Improvement Program (`esrv_svc.exe` / `ESRV_SVC_QUEENCREEK`)**, unpatched Antigravity `language_server` versions, and heavy Windows `SearchIndexer.exe` small-block churn.
  - Samples live per-process write rates and small-block ops/sec, separates Windows Chromium/Electron IPC-heavy binaries (`[IPC-included]`), reports true physical disk write rate on Windows (`\LogicalDisk(_Total)\Disk Write Bytes/sec`), and supports `--watch-dir` hot-file in-place churn detection.

### Changed
- **`scripts/ssd_guard_hook.py`**: Added `ssd_code_audit.py`, `ssd_io_bench.py`, and `ssd_system_scan.py` to `GUARD_SCRIPT_NAMES` command-position exemptions.
- **`skills/ssd-guard/scripts/ssd_audit.py`**: Exposed shared `get_process_io_counters_fast()` returning full read/write bytes and operation counts for reuse across tools.
- **`.github/workflows/ci.yml`**: Added CLI smoke tests for all 6 scripts and dogfooded `ssd_code_audit.py --fail-on high .` in cross-platform CI.
- **Documentation & Manifest (`plugin.json`, `README.md`, `SKILL.md`, `REFERENCE.md`, `assets/social-preview.png`)**: Updated for v2.0.0 with expanded keywords, Intel CIP vs Antigravity comparison, and end-to-end workflows.

## [1.1.1] - 2026-12-28

### Fixed
- **`scripts/ssd_guard_hook.py`**: Masked PowerShell here-strings (`@'...'@` / `@"..."@`) across quote, segment, group, and pipeline parsing to stop embedded apostrophes/code from desyncing checks; preserved multi-line trailing `|` and backtick continuations while scoping `Get-ChildItem -Recurse` detection to the same pipeline as `Select-String`/`sls`; allowed strictly positive `rg --max-columns <N>` / `-M <N>` limits without requiring redundant `--max-filesize` (still blocking `0`).
- **`rules/AGENTS.md`**: Aligned the `rg` guidance with the hook (`--max-columns 300 --max-columns-preview`, with `--max-filesize 2M` recommended for speed on large repos).
- **`tests/test_ssd_guard.py`**: Added 11 regression cases covering PowerShell here-strings, cross-statement vs. multi-line pipeline `Select-String` scoping, and positive/zero `rg --max-columns` / `-M` handling.

## [1.1.0] - 2026-12-19

### Upstream Status
- Google fixed Antigravity's `LogProgress` full-file rewrite bug (and redundant SQLite step writes) by switching background task logs to incremental append in **Antigravity Desktop App v2.40.1** (Dec 14, 2026) and **v2.41.1+ / v2.42.0+** (Dec 15–17, 2026; avoid interim v2.41.0), and **Antigravity CLI (`agy`) v1.5.31+** (Dec 15, 2026).

### Changed
- **Documentation & Plugin Metadata (`README.md`, `plugin.json`, `rules/AGENTS.md`, `skills/ssd-guard/SKILL.md`, `skills/ssd-guard/REFERENCE.md`)**: Added a prominent upstream-resolution notice at the top of `README.md`, updated guidance for verifying live installs (`ssd_patch_check.py`) and restarting after auto-updates, added patched Windows `v2.42.0` (`1.1x`) audit output, and documented `--probe-log` isolation and one-click removal.

### Fixed
- **`scripts/ssd_guard_hook.py`**: Hardened Windows trailing-backslash quoted-path masking (`"C:\repo\"`), eliminated ReDoS backtracking in `GIT_GREP_CMD_RE`, fixed left-to-right POSIX/PowerShell redirection ordering (`2>&1 > file` vs `> file 2>&1`), required both `-RedirectStandardOutput` and `-RedirectStandardError` for `Start-Process -NoNewWindow`, restricted script/bypass exemptions to actual command positions (`python`, `uv run`, `env`), added PowerShell `ForEach-Object` subexpression masking, and enforced `follow_symlinks=False` in `_scan_tasks_dir` and `SessionStart`.
- **`skills/ssd-guard/scripts/ssd_audit.py`**: Added explicit Win32 `ctypes` `argtypes`/`restype` (`wintypes.HANDLE`) so 64-bit handles are never truncated, tightened `language_server` process detection, captured Linux `wchar` alongside `write_bytes` in `run_watch`, tracked all logs from `t0`, and required `--older-than-hours > 0` when `--clean-stale --apply` is set.
- **`skills/ssd-guard/scripts/ssd_safe_run.py`**: Preserved and truncated oversized first lines under `--cap-bytes`, emitted true newest trailing lines/bytes under `--tail-bytes`, normalized negative POSIX signal exit codes (`128 + abs(rc)`), and ensured `KeyboardInterrupt` cleanly terminates child processes.
- **`skills/ssd-guard/scripts/ssd_patch_check.py`**: Added `--probe-log` isolation and `[ssd_patch_check] trickle start` marker matching, fixed `--trickle --duration` handling, and isolated `excess_ls_delta` when other logs grow concurrently.
- **`tests/test_ssd_guard.py`**: Expanded test suite to 12 test groups covering Windows handle signatures, quote masking, ReDoS protection, 69 `PreToolUse` cases, `ssd_audit`, `ssd_safe_run`, and `ssd_patch_check` edge cases.

## [1.0.0] - 2026-12-13

### Added
- Initial release with always-on rules, cross-platform lifecycle hooks, `ssd_audit.py`, `ssd_safe_run.py`, and `ssd_patch_check.py`.
