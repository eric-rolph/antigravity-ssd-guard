# Antigravity SSD Guard — Technical Reference

## Two Twin SSD Write-Amplification Failure Modes

`antigravity-ssd-guard` v2.0.0 guards against both recurring classes of accidental SSD write amplification in developer tools, user-built apps, and third-party background services:

| Pattern | Antigravity `LogProgress` (Dec 2026) | Intel CIP `esrv_svc.exe` (TechSpot #115168, Dec 2026) |
| :--- | :--- | :--- |
| **Mechanism** | Full-file overwrite of growing `task-*.log` from byte 0 once/sec | Unbatched tiny (~4 KB) SQLite commits on every telemetry/process-launch event |
| **Amplification** | File-level $O(T^2)$ (`10,000x–500,000x`, up to ~210 TB over 46h) | Page/journal-level (`7.98 GB` written to a `96.9 MB` DB in 24h = ~82x; `11.5 GB/day`) |
| **Engineering Fix** | Incremental `O_APPEND` + rotation / size caps | Buffer rows in RAM, batch-commit every 30–60s (~97% write reduction), `PRAGMA journal_mode=WAL` |
| **Caught By** | `rules/AGENTS.md`, `hooks.json`, `ssd_code_audit.py` (`SSD001`), `ssd_audit.py`, `ssd_patch_check.py` | `rules/AGENTS.md`, `ssd_code_audit.py` (`SSD002–SSD004`), `ssd_io_bench.py`, `ssd_system_scan.py` |

### Quadratic Full-Rewrite Math (`LogProgress` / `SSD001`)

For a file starting at $B$ bytes and growing at $R$ bytes/sec over $T$ seconds, rewriting the full file once per second writes:

$$\text{Total SSD Writes} \approx B \cdot T + \frac{1}{2} R \cdot T^2$$

### Antigravity Upstream Resolution Status (Dec 14–15, 2026)

Google patched `LogProgress` to incremental `O_APPEND` in **Antigravity Desktop App v2.40.1** and **v2.41.1+ / v2.42.0+** (skip interim `v2.41.0`) and **Antigravity CLI (`agy`) v1.5.31+**. Always restart running sessions after auto-updates so no stale `language_server` stays in memory, and verify with `ssd_patch_check.py`.

---

## Pillar 1: Static Code Audit Rule Catalog (`ssd_code_audit.py`)

Analyzes **Python** (via `ast` with loop-variable awareness so iterating distinct files like `for p in files: p.write_text(...)` does not false-positive) plus **JavaScript/TypeScript**, **Go**, and **Rust**.

| Rule | Severity | Pattern Detected | Recommended Fix |
| :--- | :--- | :--- | :--- |
| `SSD001` | `HIGH` | Full-file overwrite (`write_text`, `write_bytes`, `open(..., "w")`, `writeFileSync`, `os.WriteFile`, `fs::write`) to a static/non-varying path inside a loop or `setInterval` | Use `O_APPEND` / JSONL for streams, or debounce dirty-checked snapshots outside tight loops. |
| `SSD002` | `HIGH` | Unbatched SQLite `commit()`, `with conn:`, `sqlite3.connect()`, or autocommit `INSERT`/`UPDATE`/`DELETE` inside a loop or timer | Buffer events in memory and commit in batches (`executemany` / single transaction) on a 30–60s or 500-row cadence. |
| `SSD003` | `MEDIUM` / `HIGH` | Persistent SQLite DB written without `PRAGMA journal_mode=WAL` (`MEDIUM`), or `VACUUM` executed inside a loop/timer (`HIGH`) | Set `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` on open; keep `VACUUM` offline only. |
| `SSD004` | `HIGH` | `os.fsync`, `os.fdatasync`, `fsyncSync`, `.Sync()`, `sync_all`, `sync_data` called inside a loop or timer | Buffer writes and sync once per checkpoint interval. |
| `SSD005` | `MEDIUM` | Unrotated `logging.FileHandler` in a daemon/server module | Use `RotatingFileHandler` or `TimedRotatingFileHandler`, and throttle high-frequency polling logs. |

Suppress intentional lines with `# ssd-guard-ignore` or `// ssd-guard-ignore` (or scoped: `# ssd-guard-ignore: SSD001,SSD003`).

---

## Pillar 2: Runtime I/O Profiler & CI Gate (`ssd_io_bench.py`)

Profiles any command or daemon for `--duration N` seconds (or until exit) while watching `--watch-dir`:

- **Windows:** Holds an explicit `PROCESS_QUERY_LIMITED_INFORMATION` handle across child exit (`ctypes` with `wintypes.HANDLE`) so `GetProcessIoCounters` reports exact final lifetime `WriteTransferCount` and `WriteOperationCount` even for short-lived processes.
- **Linux:** Samples `/proc/<pid>/io` (`write_bytes`, `wchar`, `syscw`) across the entire descendant tree while running, with `os.wait4` `ru_oublock` fallback.
- **macOS:** Captures kernel `os.wait4` `ru_oublock` (512-byte output blocks) alongside `--watch-dir` `mtime_ns` hot-file churn tracking.
- **Small-Block Thrash Heuristic:** Triggers when `write_ops >= 100`, `avg_kb_per_op <= 8.0 KB`, and `write_ops_per_sec >= 10.0`.
- **Budget Gates:** `--max-gb-per-day`, `--max-write-mb`, `--max-amp`, and `--fail-on-small-block-thrash` exit with code `1` on violations.

---

## Pillar 3: System-Wide Host Scanner (`ssd_system_scan.py`)

100% read-only host audit catching third-party background SSD thrashers:

- **Known-offender checks (zero elevation):**
  - **Intel Computing Improvement Program (CIP):** Checks `esrv_svc.exe`, Windows service `*ESRV*` (`ESRV_SVC_QUEENCREEK`), and `Intel\SUR\QUEENCREEK\intermediate_data`. Safe to uninstall via **Windows Settings → Apps → Installed apps** without affecting Intel drivers.
  - **Unpatched Antigravity `language_server`:** Semver check flagging Desktop `<= 2.40.0` / `2.41.0` and CLI `<= 1.5.30`.
  - **Windows `SearchIndexer.exe` advisory:** Flags heavy cumulative 2–4 KB index churn (suggests excluding volatile dev/build folders rather than disabling search).
- **Windows IPC vs Physical Disk Accuracy:** `Win32_Process.WriteTransferCount` includes pipe/Mojo IPC I/O for Chromium/Electron apps (`chrome.exe`, `Antigravity.exe`, `Code.exe`, etc.). `ssd_system_scan.py` annotates/separates known IPC-heavy binaries by default (pass `--include-ipc` to show them) and prints true host-wide physical disk write rate from `\LogicalDisk(_Total)\Disk Write Bytes/sec`.
- **Hot-file churn (`--watch-dir`):** Detects files whose `mtime_ns` ticks repeatedly while size stays within ±10% — catching both SQLite in-place 4 KB page rewrites and full-file overwrites across any application.

---

## Hook Architecture (`hooks.json` + `scripts/ssd_guard_hook.py`)

| Hook Event | Scope | Overhead | Behavior |
| :--- | :--- | :--- | :--- |
| `PreToolUse` (`run_command`) | Every shell call | < 15 ms (0 disk writes) | Denies unredirected `IsDaemon: true`, unredirected `WaitMsBeforeAsync <= 1000`, and unbounded recursive searches (`rg`, `grep -r`, `git grep`, `findstr /s`, recursive `Select-String`). |
| `PreInvocation` | Current session | < 1 ms (0 disk writes when clean) | Scans current conversation's `.system_generated/tasks/task-*.log` for active files >= 2 MB modified within 180s; injects a debounced `systemMessage` per severity bucket. |
| `SessionStart` | All sessions | ~55 ms (0 disk writes) | Scans `~/.gemini/antigravity*/brain/*/.system_generated/tasks/` (1.5s budget) for any active log >= 2 MB modified within 120s. |

`hooks.json` uses a cross-platform `python ... || python3 ... || py -3 ...` chain compatible with Windows `cmd /c` and macOS/Linux `sh -c`. Append `# ssd-guard-ok` (or set `SSD_GUARD_BYPASS=1`) to intentionally bypass `PreToolUse`; all six `ssd_*.py` scripts are automatically exempted in command position.
