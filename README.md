<p align="center">
  <img src="assets/social-preview.png" alt="Antigravity SSD Guard v2.0 — Prevent SSD Write Amplification Across Code, CI & Host Apps" width="100%">
</p>

# Antigravity SSD Guard

**Prevent accidental SSD write amplification in code you write, in CI, and in background apps on your machine — including Google Antigravity's `LogProgress` bug and Intel's Computing Improvement Program (`esrv_svc.exe`).**

[![CI](https://github.com/eric-rolph/antigravity-ssd-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/eric-rolph/antigravity-ssd-guard/actions/workflows/ci.yml)
[![Release: v2.0.0](https://img.shields.io/badge/Release-v2.0.0-0EA5E9.svg)](https://github.com/eric-rolph/antigravity-ssd-guard/releases)
[![Antigravity LogProgress: Fixed](https://img.shields.io/badge/Antigravity%20LogProgress-Fixed%20(App%202.40.1%2B%20%7C%20CLI%201.5.31%2B)-10B981.svg)](https://antigravity.google/docs/changelog)
[![License: MIT](https://img.shields.io/badge/License-MIT-0EA5E9.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-0F766E.svg)](#install)
[![Python](https://img.shields.io/badge/Python-3.10%2B%20(Zero%20Deps)-3776AB.svg)](#cli-tools)

---

## Why v2.0.0 Exists

This plugin started as a temporary shield for Google Antigravity's `LogProgress` bug (which rewrote entire `task-*.log` files once per second). Google fixed that bug in mid-December 2026 — and shortly afterward, [independent ETW testing (TechSpot #115168)](https://www.techspot.com/news/115168-intel-data-collection-app-caught-writing-115gb-laptop.html) caught **Intel's Computing Improvement Program (`esrv_svc.exe` / `ESRV_SVC_QUEENCREEK`)** writing **11.5 GB/day** to a laptop SSD by committing tiny ~4 KB SQLite updates continuously (writing **7.98 GB** to a **96.9 MB** DB in 24 hours — ~82x amplification, ~97% eliminable by batching once a minute).

Both bugs come from the same class of mistake, and AI coding agents or developers can introduce them by accident in any daemon, logger, or local SQLite app:

| Failure Mode | Antigravity `LogProgress` (`<= v2.40.0`) | Intel CIP `esrv_svc.exe` (TechSpot #115168) |
| :--- | :--- | :--- |
| **Root cause** | Full-file overwrite of growing `task-*.log` from byte 0 once/sec | Unbatched tiny (~4 KB) SQLite commits on every telemetry / process-launch event |
| **Observed wear** | $O(T^2)$ full rewrites (`10,000x–500,000x`; up to ~210 TB over 46h) | `7.98 GB` written to a `96.9 MB` DB in 24h (~82x; `11.5 GB/day` total) |
| **Real fix** | Incremental `O_APPEND` + size/column caps | Buffer in RAM, batch-commit every 30–60s (~97% fewer writes) + `PRAGMA journal_mode=WAL` |
| **Caught by v2.0.0** | `rules/AGENTS.md`, `hooks.json`, `ssd_code_audit.py` (`SSD001`), `ssd_audit.py`, `ssd_patch_check.py` | `rules/AGENTS.md`, `ssd_code_audit.py` (`SSD002–SSD004`), `ssd_io_bench.py`, `ssd_system_scan.py` |

**v2.0.0** keeps all the Antigravity verification and cleanup tools while expanding into three evergreen pillars:

1. **Code you write (`rules/AGENTS.md` + `ssd_code_audit.py`)** — always-on persistence rules plus a zero-dependency static linter (`SSD001–SSD005`) for Python, JS/TS, Go, and Rust.
2. **Runtime CI verification (`ssd_io_bench.py`)** — profiles any app or daemon and fails CI if projected GB/day, write amplification, or 4 KB small-block thrashing exceeds your budget.
3. **Host diagnostics (`ssd_system_scan.py` + `ssd_audit.py`)** — read-only scan across all running processes and services (catching Intel CIP `esrv_svc.exe`, unpatched Antigravity builds, heavy `SearchIndexer.exe` churn, and hot in-place file rewrites).

---

## Install

All rules, hooks, `/ssd-guard` skill workflows, and 6 standalone Python scripts ship in one plugin. You can disable or remove it in one click anytime without editing `~/.gemini/GEMINI.md`.

### Antigravity CLI (`agy`)

```bash
agy plugin install https://github.com/eric-rolph/antigravity-ssd-guard
```

### Antigravity App / IDE (Global across all workspaces)

**macOS / Linux:**
```bash
git clone https://github.com/eric-rolph/antigravity-ssd-guard.git ~/.gemini/config/plugins/antigravity-ssd-guard
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/eric-rolph/antigravity-ssd-guard.git "$env:USERPROFILE\.gemini\config\plugins\antigravity-ssd-guard"
```

### Workspace-Only or Standalone Scripts

Clone into `.agents/plugins/antigravity-ssd-guard` for a single repo, or clone anywhere to run the standalone scripts directly (Python 3.10+ stdlib only; on Windows type `python` instead of `python3`).

---

## CLI Tools

All six scripts live in [`skills/ssd-guard/scripts/`](skills/ssd-guard/scripts/) and need Python 3.10+ with zero third-party packages.

### 1. `ssd_code_audit.py` — Static Linter for SSD Write-Amplification Bugs

Uses Python `ast` (with loop-variable path-variance checks so `for p in files: p.write_text(...)` does not false-positive) plus structural scanners for **JS/TS, Go, and Rust**:

```bash
# Audit an entire repo
python3 skills/ssd-guard/scripts/ssd_code_audit.py .

# Audit only changed lines in git diff / staged commit (great for PRs & pre-commit)
python3 skills/ssd-guard/scripts/ssd_code_audit.py --diff HEAD --fail-on high
python3 skills/ssd-guard/scripts/ssd_code_audit.py --staged --fail-on medium
```

| Rule | Severity | What it catches | Fix |
| :--- | :--- | :--- | :--- |
| **`SSD001`** | `HIGH` | Full-file overwrite (`write_text`, `open(..., "w")`, `writeFileSync`, `os.WriteFile`, `fs::write`) to a non-varying path inside a loop or `setInterval` *(Antigravity pattern)* | Append incrementally (`O_APPEND` / JSONL) + rotation, or debounce dirty-checked snapshots outside the loop. |
| **`SSD002`** | `HIGH` | Unbatched SQLite `commit()`, `with conn:`, `sqlite3.connect()`, or per-row writes inside loops/timers *(Intel CIP pattern)* | Buffer rows in RAM and flush in batches (`executemany` / explicit transaction) every 30–60s or 500+ rows. |
| **`SSD003`** | `MED` / `HIGH` | Persistent SQLite DB written without `PRAGMA journal_mode=WAL` (`MEDIUM`), or `VACUUM` inside a loop (`HIGH`) | Set `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` on open; keep `VACUUM` offline only. |
| **`SSD004`** | `HIGH` | `os.fsync`, `fdatasync`, `fsyncSync`, `.Sync()`, `sync_all`, `sync_data` inside a loop or timer | Buffer writes and sync once per checkpoint interval. |
| **`SSD005`** | `MEDIUM` | Unrotated `logging.FileHandler` in a daemon/server module | Use `RotatingFileHandler` / `TimedRotatingFileHandler` and throttle polling access logs. |

Suppress intentional lines inline with `# ssd-guard-ignore` or `// ssd-guard-ignore` (or scoped: `# ssd-guard-ignore: SSD001`).

### 2. `ssd_io_bench.py` — Runtime Write-Amplification Profiler & CI Gate

Profile any script, daemon, or integration test to verify its real I/O footprint before shipping:

```bash
python3 skills/ssd-guard/scripts/ssd_io_bench.py \
  --duration 15 \
  --watch-dir ./data \
  --max-gb-per-day 0.5 \
  --max-amp 10 \
  --fail-on-small-block-thrash \
  -- python3 my_daemon.py
```

- **Windows:** Keeps an explicit Win32 `PROCESS_QUERY_LIMITED_INFORMATION` handle open across child exit so `GetProcessIoCounters` reads exact final lifetime bytes and write-op counts.
- **Linux:** Samples `/proc/<pid>/io` (`write_bytes`, `wchar`, `syscw`) across the child process tree.
- **macOS:** Captures kernel `os.wait4` `ru_oublock` (512-byte blocks) + `--watch-dir` hot-file `mtime` churn.

### 3. `ssd_system_scan.py` — System-Wide Third-Party Thrasher Scanner (Read-Only)

Audit all running processes and services on your host to catch background SSD thrashers like **Intel CIP (`esrv_svc.exe` / `ESRV_SVC_QUEENCREEK`)**:

```bash
# Known-offender checks + 5-second live write-rate & small-block ops/sec scan
python3 skills/ssd-guard/scripts/ssd_system_scan.py --watch 5

# Also watch a directory for in-place flat-size file churn
python3 skills/ssd-guard/scripts/ssd_system_scan.py --watch 10 --watch-dir ./data
```

- Checks for **Intel Computing Improvement Program** (`esrv_svc.exe`, service `ESRV_SVC_QUEENCREEK`, `Intel\SUR\QUEENCREEK\intermediate_data`), **unpatched Antigravity builds**, and heavy Windows `SearchIndexer.exe` 2–4 KB churn.
- On Windows, separates Chromium/Electron IPC-heavy binaries (`[IPC-included]`) from real disk services and reports true host physical disk write rate via `\LogicalDisk(_Total)\Disk Write Bytes/sec`.

### 4. `ssd_audit.py` — Antigravity Task-Log Audit & Safe Stale Cleanup

```bash
# Read-only inventory + 4-second live language_server write-amplification meter
python3 skills/ssd-guard/scripts/ssd_audit.py --watch 4

# Dry-run stale cleanup (strictly inactive task-<digits>.log >= 5 MB and > 24h old)
python3 skills/ssd-guard/scripts/ssd_audit.py --clean-stale --min-mb 5 --older-than-hours 24

# Apply cleanup (NEVER touches conversations/*.db, state.vscdb, or transcript.jsonl)
python3 skills/ssd-guard/scripts/ssd_audit.py --clean-stale --min-mb 5 --older-than-hours 24 --apply
```

### 5. `ssd_safe_run.py` — `O(1)`-Stdout Job Wrapper & Byte/Column-Capped Search Runner

```bash
# Redirect noisy renders/training/daemons sequentially to a file (0 B/s task log while running)
python3 skills/ssd-guard/scripts/ssd_safe_run.py --log scratch/train.log -- python3 train.py

# Byte & line-width capped search (immune to 245 MB single-line minified JSON files)
python3 skills/ssd-guard/scripts/ssd_safe_run.py --cap-bytes 65536 --max-line-chars 300 -- git grep "pattern"
```

### 6. `ssd_patch_check.py` — Verify Your Antigravity Release Is Patched

```bash
# Passive check (0 bytes written by probe)
python3 skills/ssd-guard/scripts/ssd_patch_check.py --passive --duration 5

# Optional isolated measurement against a controlled ~1 MB trickle log
python3 skills/ssd-guard/scripts/ssd_patch_check.py --measure --duration 5 --probe-log <path-to-task.log>
```

---

## Antigravity `LogProgress` Version Status

| Your Antigravity version | Has Google's fix? | What to do |
| :--- | :--- | :--- |
| Desktop app **2.41.1 or newer**, or **2.40.1** | Yes | Fully restart after updating; verify with `ssd_audit.py --watch 4` |
| Desktop app **2.41.0** | No | Update — this interim build briefly missed the cherry-pick |
| Desktop app **2.40.0 or older** | No | Update, or keep this plugin enabled to block runaway logs |
| Command line (`agy`) **1.5.31 or newer** | Yes | Fully restart running `agy` sessions |
| Command line (`agy`) **1.5.30 or older** | No | Run `agy update`, or keep this plugin enabled |

> **Windows 2.42.0 note:** We measured normal `1.1x` writes on Windows Desktop 2.42.0 (down from `26,342.8x` on 2.40.0), though [one user reported](https://github.com/google-antigravity/antigravity-cli/issues/1641#issuecomment-7917787405) high writes on 2.42.0 — always restart after auto-updates and check your own build with `ssd_audit.py --watch 4` or `ssd_patch_check.py`.

---

## Add SSD Write Checks to Any Repo's CI

```yaml
- name: Audit code for SSD write-amplification anti-patterns
  run: python skills/ssd-guard/scripts/ssd_code_audit.py --fail-on high .
```

---

## FAQ

<details>
<summary><strong>How do I remove Intel's Computing Improvement Program (<code>esrv_svc.exe</code>) if detected?</strong></summary>

Intel Computing Improvement Program (CIP) is optional telemetry — removing it leaves Intel GPU, Wi-Fi, chipset, and Bluetooth drivers untouched. On Windows, open **Settings → Apps → Installed apps**, find **Intel Computing Improvement Program**, click **Uninstall**, and reboot.
</details>

<details>
<summary><strong>Why does batching SQLite commits reduce wear by ~97%?</strong></summary>

In default `DELETE` journal mode, every single `commit()` writes a rollback journal, fsyncs it, rewrites one or more 4 KB B-tree pages in the main `.db` file, fsyncs again, and deletes the journal. Buffering events in memory and committing in batches every 30–60 seconds (or 500+ rows) with `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` collapses thousands of 4 KB page rewrites into a few sequential appends.
</details>

<details>
<summary><strong>Why do <code>Antigravity.exe</code> / <code>chrome.exe</code> show high WriteTransferCount on Windows?</strong></summary>

Windows `Win32_Process.WriteTransferCount` includes inter-process pipe/Mojo IPC I/O alongside physical disk writes. `ssd_system_scan.py` filters Chromium/Electron IPC-heavy binaries out of the main alert table (pass `--include-ipc` to view them) and prints true host physical disk write rate from `\LogicalDisk(_Total)\Disk Write Bytes/sec`. For exact per-file physical attribution on Windows, use Resource Monitor (`resmon` → Disk tab) or elevated Kernel File ETW (e.g., WearWarden).
</details>

<details>
<summary><strong>How do I disable/uninstall the plugin or run the tests locally?</strong></summary>

- Disable or uninstall anytime in **Antigravity → Customizations → Installed → Antigravity SSD Guard** or run `agy plugin uninstall antigravity-ssd-guard`.
- Run all 16 cross-platform test groups locally:
  ```bash
  python3 tests/test_ssd_guard.py
  ```
</details>

---

## References

- Intel CIP `esrv_svc.exe` 11.5 GB/day SSD write discovery (alex8642 / WearWarden): [TechSpot #115168](https://www.techspot.com/news/115168-intel-data-collection-app-caught-writing-115gb-laptop.html)
- Antigravity `LogProgress` fix changelog (`v2.40.1`, `v2.41.1`, `v2.42.0`): [Antigravity Changelog](https://antigravity.google/docs/changelog)
- Upstream Antigravity forum & CLI threads: [Google AI Developers Forum #208954](https://discuss.ai.google.dev/t/antigravity-is-about-to-kill-my-ssd/208954) · [antigravity-cli#1641](https://github.com/google-antigravity/antigravity-cli/issues/1641)
- Official Antigravity Plugin Spec: [antigravity.google/docs/plugins](https://antigravity.google/docs/plugins)

## License

[MIT](LICENSE)
