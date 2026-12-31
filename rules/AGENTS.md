# SSD Write-Amplification Guard (Coding & Host Rules)

SSD write amplification happens in two recurring ways across developer tools and background apps: **(1) full-file overwrites on growing logs/state** (the Antigravity `LogProgress` bug, fixed upstream in App v2.40.1/v2.41.1+ and CLI v1.5.31+) and **(2) high-frequency unbatched tiny SQLite/file commits** (the Intel CIP `esrv_svc.exe` 4 KB page-thrashing pattern).

Follow these rules whenever writing persistent code or running long-lived commands:

## 1. SSD-Safe Persistence Rules (Code You Write)
- **Batch SQLite & local DB writes:** Never `commit()` or open a new transaction per event inside loops, callbacks, or high-frequency timers. Buffer rows in memory and flush in batches (`executemany` / explicit transaction) every 30–60s or 500+ rows.
- **Enable SQLite WAL mode for local telemetry/state DBs:** Configure `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` to avoid rollback-journal double-writes. Never run `VACUUM` inside recurring loops.
- **Use append-only logs & debounced snapshots:** Never call `write_text`, `json.dump(..., "w")`, `fs.writeFileSync`, `os.WriteFile`, or `fs::write` on a growing file inside a loop/timer. Append incrementally (`O_APPEND` / JSONL) with rotation (`RotatingFileHandler`), or debounce snapshots only when state changes.
- **Avoid per-event `fsync` & noisy polling access logs:** Do not call `os.fsync()` / `sync_all()` per iteration in hot loops, and suppress/throttle HTTP access logging on high-frequency local polling routes (e.g., `/health`, `/api/now-playing`).
- **Audit & benchmark before shipping:** Run `ssd_code_audit.py` on persistence/daemon code and `ssd_io_bench.py` on long-running services to catch write-amplification regressions early.

## 2. Runtime Command & Host Hygiene
- **Keep background `run_command` stdout bounded (`O(1)`):** For daemons (`IsDaemon: true`), renders, ML training, builds, watchers, or intentionally backgrounded jobs (`WaitMsBeforeAsync <= 1000`), redirect stdout+stderr to a file (`*> path/to/run.log` in PowerShell, `> path/to/run.log 2>&1` in bash) or wrap with `ssd_safe_run.py`. Inspect logs with bounded `read_file` ranges.
- **Cap search output by bytes AND line length:** `head -n` / `Select-Object -First` lets 245 MB minified JSON lines pass through. For `rg`, always include `--max-columns 300 --max-columns-preview` (or use `-l`/`-c`; `--max-filesize 2M` recommended for speed on large repos). For recursive `grep`/`git grep`/`findstr`/`Select-String`, redirect to a file, pipe through `head -c 65536`, or wrap with `ssd_safe_run.py --cap-bytes 65536 --max-line-chars 300 -- <cmd>`.
- **Bound task lifetimes & clean safely:** Set `NotificationTimeoutSeconds` on finite background tasks, kill runaway tasks via `manage_task(kill)`, and use `ssd_system_scan.py` / `ssd_audit.py` / `ssd_patch_check.py` (never delete `conversations/*.db`, `state.vscdb`, or `transcript.jsonl`).
