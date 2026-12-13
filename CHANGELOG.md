# Changelog

All notable changes to **Antigravity SSD Guard** are documented in this file.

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
