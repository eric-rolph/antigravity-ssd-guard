# Changelog

All notable changes to **Antigravity SSD Guard** are documented in this file.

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
- **Always-On Global Rules (`rules/AGENTS.md`)**: Enforces `O(1)` background task stdout via file redirection, byte + column caps on recursive searches, and bounded background task lifetimes across all workspaces.
- **Cross-Platform Runtime Hooks (`hooks.json`, `scripts/ssd_guard_hook.py`)**:
  - `PreToolUse` guard on `run_command` blocking unredirected daemons (`IsDaemon: true`), unredirected intentional background tasks (`WaitMsBeforeAsync <= 1000`), and unbounded recursive text searches (`rg`, `grep -r`, `git grep`, `findstr /s`, recursive `Select-String`).
  - `PreInvocation` sub-millisecond, zero-disk-write active task-log bloat watchdog with severity-bucketed debouncing.
  - `SessionStart` fast cross-conversation active task-log scanner.
- **Skill & Zero-Dependency CLI Scripts (`skills/ssd-guard/`)**:
  - `ssd_audit.py`: Fast cross-platform auditor across `~/.gemini/antigravity*/brain`, `--watch` live write-amplification meter, `language_server` version/I/O telemetry, and dry-run-by-default `--clean-stale` cleanup.
  - `ssd_safe_run.py`: `O(1)`-stdout sequential log wrapper (`--log`) and fixed-chunk byte + line-width capped stream runner (`--cap-bytes`, `--max-line-chars`).
  - `ssd_patch_check.py`: Passive (`--passive`) and controlled ~12 MB micro-probe (`--trickle` + `--measure`) verifier to detect when Google patches `LogProgress` to `O_APPEND`.
- **Cross-Platform CI**: GitHub Actions test matrix covering Ubuntu, macOS, and Windows.
