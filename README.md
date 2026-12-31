<p align="center">
  <img src="assets/social-preview.png" alt="Antigravity SSD Guard v2.0 — Prevent SSD Write Amplification Across Code, CI & Host Apps" width="100%">
</p>

# Antigravity SSD Guard — Prevent SSD Write Amplification Across Your Code, CI & Host

[![CI](https://github.com/eric-rolph/antigravity-ssd-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/eric-rolph/antigravity-ssd-guard/actions/workflows/ci.yml)
[![Version: v2.0.0](https://img.shields.io/badge/Release-v2.0.0-0EA5E9.svg)](https://github.com/eric-rolph/antigravity-ssd-guard/releases)
[![Antigravity LogProgress Bug: Fixed](https://img.shields.io/badge/Antigravity%20LogProgress-Fixed%20(App%202.40.1%2B%20%7C%20CLI%201.5.31%2B)-10B981.svg)](https://antigravity.google/docs/changelog)
[![License: MIT](https://img.shields.io/badge/License-MIT-0EA5E9.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-0F766E.svg)](#quick-install-30-seconds)
[![Python](https://img.shields.io/badge/Python-3.10%2B%20(Zero%20Deps)-3776AB.svg)](#cli-tools-zero-dependencies)

**An evergreen Google Antigravity plugin, skill, lifecycle hook suite, static code linter, runtime I/O profiler, and system-wide host scanner that stops accidental SSD / NVMe write amplification (TBW burn) — in code you build, in CI, and in third-party background services like Intel's Computing Improvement Program (`esrv_svc.exe`) or unpatched Antigravity builds.**

> [!NOTE]
> **From Single-Bug Workaround (`v1.x`) to Full SSD Write-Amplification Guard (`v2.0.0`)**
>
> Google patched Antigravity's own `LogProgress` full-buffer rewrite bug in **Desktop App v2.40.1 / v2.41.1+** (skip interim `v2.41.0`) and **CLI `agy` v1.5.31+** (Dec 14–15, 2026). Shortly afterward, [independent ETW testing (TechSpot #115168)](https://www.techspot.com/news/115168-intel-data-collection-app-caught-writing-115gb-laptop.html) caught **Intel's Computing Improvement Program (`esrv_svc.exe` / `ESRV_SVC_QUEENCREEK`)** writing **11.5 GB/day** to a laptop SSD via unbatched 4 KB SQLite commits (writing **7.98 GB** to a **96.9 MB** DB — **~82x** amplification, ~97% eliminable by batching once/minute).
>
> **v2.0.0** generalizes `antigravity-ssd-guard` so neither AI agents nor background apps silently cook your SSD anywhere else.

---

## Two Twin SSD Write-Amplification Bugs (And How v2.0.0 Prevents Both)

| Failure Mode | Antigravity `LogProgress` (`<= v2.40.0`) | Intel CIP `esrv_svc.exe` (TechSpot #115168) |
| :--- | :--- | :--- |
| **Root cause** | Full-file overwrite of growing `task-*.log` from byte 0 once/sec | Unbatched tiny (~4 KB) SQLite commits on every telemetry / process-launch event |
| **Wear impact** | $O(T^2)$ full rewrites (`10,000x–500,000x`; up to ~210 TB over 46h) | `7.98 GB` written to a `96.9 MB` DB in 24h (~82x; `11.5 GB/day` total) |
| **Real fix** | Incremental `O_APPEND` + size/column caps | Buffer in RAM, batch-commit every 30–60s (~97% fewer writes) + `PRAGMA journal_mode=WAL` |
| **Caught by v2.0.0** | `rules/AGENTS.md`, `hooks.json`, `ssd_code_audit.py` (`SSD001`), `ssd_audit.py`, `ssd_patch_check.py` | `rules/AGENTS.md`, `ssd_code_audit.py` (`SSD002–SSD004`), `ssd_io_bench.py`, `ssd_system_scan.py` |

---

## Quick Install (30 Seconds)

All pillars (always-on rules, lifecycle hooks, `/ssd-guard` skill, and 6 zero-dependency Python CLI scripts) ship as **one self-contained Antigravity plugin** — disable or remove it in one click anytime without editing `~/.gemini/GEMINI.md`.

### Option 1: Antigravity CLI (`agy`) — Recommended

```bash
agy plugin install https://github.com/eric-rolph/antigravity-ssd-guard
```

### Option 2: Antigravity App / IDE (Global Install Across All Workspaces)

**macOS / Linux:**
```bash
git clone https://github.com/eric-rolph/antigravity-ssd-guard.git ~/.gemini/config/plugins/antigravity-ssd-guard
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/eric-rolph/antigravity-ssd-guard.git "$env:USERPROFILE\.gemini\config\plugins\antigravity-ssd-guard"
```

### Option 3: Workspace-Only Install

Clone into `.agents/plugins/antigravity-ssd-guard` inside any project repository.

---

## Three Evergreen Pillars + Antigravity Guardrails

```mermaid
flowchart TB
    subgraph P1["Pillar 1: Code You Write (Prevent Accidents Early)"]
        R["Always-On Persistence Rules<br/>(rules/AGENTS.md)"]
        L["Static AST & Multi-Lang Linter<br/>ssd_code_audit.py (SSD001-SSD005)"]
    end
    subgraph P2["Pillar 2: Runtime CI Verification"]
        B["Write-Amp Profiler & Budget Gate<br/>ssd_io_bench.py (--max-gb-per-day, --max-amp)"]
    end
    subgraph P3["Pillar 3: Host & Antigravity Diagnostics"]
        S["System-Wide Thrasher Scanner<br/>ssd_system_scan.py (Intel CIP, SearchIndexer, hot files)"]
        A["Antigravity Task-Log Tools & Hooks<br/>hooks.json, ssd_audit.py, ssd_safe_run.py, ssd_patch_check.py"]
    end
    P1 --> P2 --> P3
```

---

## CLI Tools (Zero Dependencies — Python 3.10+ Stdlib Only)

All six scripts live in [`skills/ssd-guard/scripts/`](skills/ssd-guard/scripts/) and run on **macOS, Windows, and Linux** with zero third-party packages. *(On Windows, substitute `python` for `python3`.)*

### 1. `ssd_code_audit.py` — Static Linter for SSD Write-Amplification Bugs

Catches accidental write-amplification bugs in **Python** (true `ast` analysis with loop-variable awareness so `for p in files: p.write_text(...)` does not false-positive), **JavaScript/TypeScript**, **Go**, and **Rust**:

```bash
# Audit an entire repository
python3 skills/ssd-guard/scripts/ssd_code_audit.py .

# Audit only changed lines in your current git diff / staged commit (great for PRs & pre-commit)
python3 skills/ssd-guard/scripts/ssd_code_audit.py --diff HEAD --fail-on high
python3 skills/ssd-guard/scripts/ssd_code_audit.py --staged --fail-on medium
```

| Rule | Severity | What It Catches | Fix |
| :--- | :--- | :--- | :--- |
| **`SSD001`** | `HIGH` | Full-file overwrite (`write_text`, `open(..., "w")`, `writeFileSync`, `os.WriteFile`, `fs::write`) to a non-varying path inside a loop or `setInterval` *(Antigravity pattern)* | Use append-only `O_APPEND` / JSONL + rotation, or debounce snapshots outside the loop. |
| **`SSD002`** | `HIGH` | Unbatched SQLite `commit()`, `with conn:`, `sqlite3.connect()`, or per-row writes inside loops/timers *(Intel CIP pattern)* | Buffer in RAM and flush in batches (`executemany` / explicit transaction) every 30–60s or 500+ rows. |
| **`SSD003`** | `MED` / `HIGH` | Persistent SQLite DB written without `PRAGMA journal_mode=WAL` (`MEDIUM`), or `VACUUM` inside a loop (`HIGH`) | Configure `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` on open; keep `VACUUM` offline only. |
| **`SSD004`** | `HIGH` | `os.fsync`, `fdatasync`, `fsyncSync`, `.Sync()`, `sync_all`, `sync_data` inside a loop or timer | Buffer writes and sync once per checkpoint interval. |
| **`SSD005`** | `MEDIUM` | Unrotated `logging.FileHandler` in a daemon/server module | Use `RotatingFileHandler` / `TimedRotatingFileHandler` and throttle polling access logs. |

Suppress intentional lines inline with `# ssd-guard-ignore` or `// ssd-guard-ignore` (or scoped: `# ssd-guard-ignore: SSD001`).

### 2. `ssd_io_bench.py` — Runtime Write-Amplification Profiler & CI Gate

Profile any script, daemon, or integration test to verify its real I/O footprint before shipping:

```bash
# Profile a daemon for 15 seconds and fail CI if it exceeds 0.5 GB/day, 10x amp, or 4 KB thrashing
python3 skills/ssd-guard/scripts/ssd_io_bench.py \
  --duration 15 \
  --watch-dir ./data \
  --max-gb-per-day 0.5 \
  --max-amp 10 \
  --fail-on-small-block-thrash \
  -- python3 my_daemon.py
```

- **Windows:** Holds an explicit Win32 `PROCESS_QUERY_LIMITED_INFORMATION` handle across child exit so `GetProcessIoCounters` captures exact final lifetime bytes & write-op counts with zero race conditions.
- **Linux:** Tracks `/proc/<pid>/io` (`write_bytes`, `wchar`, `syscw`) across the entire child process tree.
- **macOS:** Captures kernel `os.wait4` `ru_oublock` (512-byte filesystem blocks) + `--watch-dir` hot-file `mtime` churn.

### 3. `ssd_system_scan.py` — System-Wide Third-Party SSD Thrasher Scanner (Read-Only)

Scan **all running processes and services** on your machine to catch background write thrashers like **Intel CIP (`esrv_svc.exe` / `ESRV_SVC_QUEENCREEK`)**:

```bash
# Check known offenders + 5-second live process write-rate & small-block ops/sec scan
python3 skills/ssd-guard/scripts/ssd_system_scan.py --watch 5

# Also watch a specific data directory for in-place flat-size file churn
python3 skills/ssd-guard/scripts/ssd_system_scan.py --watch 10 --watch-dir ./data
```

- Flags **Intel Computing Improvement Program** (`esrv_svc.exe`, service `ESRV_SVC_QUEENCREEK`, `Intel\SUR\QUEENCREEK\intermediate_data`) with safe uninstall steps.
- Flags **unpatched Antigravity `language_server`** (`<= 2.40.0`, `2.41.0`, or CLI `<= 1.5.30`) and heavy Windows `SearchIndexer.exe` 2–4 KB churn.
- On Windows, separates Chromium/Electron IPC-heavy binaries (`[IPC-included]`) from real disk services and prints true physical disk write rate via `\LogicalDisk(_Total)\Disk Write Bytes/sec`.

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

## Add SSD Write-Amplification Checks to Any Repo's CI

Drop a 3-line check into GitHub Actions so no PR accidentally introduces unbatched SQLite commits or loop file rewrites:

```yaml
- name: Audit code for SSD write-amplification anti-patterns
  run: python skills/ssd-guard/scripts/ssd_code_audit.py --fail-on high .
```

---

## FAQ & Troubleshooting

<details>
<summary><strong>How do I stop Intel's Computing Improvement Program (<code>esrv_svc.exe</code>) if detected?</strong></summary>

Intel Computing Improvement Program (CIP) is optional telemetry — removing it does **not** affect Intel GPU, Wi-Fi, chipset, or Bluetooth drivers. On Windows, open **Settings → Apps → Installed apps**, search for **Intel Computing Improvement Program**, click **Uninstall**, and reboot.
</details>

<details>
<summary><strong>Why is batching SQLite commits so effective?</strong></summary>

In default `DELETE` journal mode, every individual `commit()` writes a rollback journal, fsyncs it, rewrites one or more 4 KB B-tree pages in the main `.db` file, fsyncs again, and deletes the journal. Buffering events in memory and committing once every 30–60 seconds (or 500+ rows) in `PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL;` reduces physical flash writes by **~95–99%** (simulated at ~97% reduction on Intel CIP's workload).
</details>

<details>
<summary><strong>Which Antigravity versions fixed the original <code>LogProgress</code> bug?</strong></summary>

Google fixed `LogProgress` in **Antigravity Desktop App v2.40.1** and **v2.41.1+ / v2.42.0+** (skip interim `v2.41.0`) and **Antigravity CLI (`agy`) v1.5.31+**. Always fully restart Antigravity after auto-updates so no stale `language_server` stays in memory, and verify with `ssd_patch_check.py`.
</details>

<details>
<summary><strong>Why does <code>Antigravity.exe</code> / <code>chrome.exe</code> show high WriteTransferCount on Windows?</strong></summary>

Windows `Win32_Process.WriteTransferCount` includes inter-process pipe/Mojo IPC I/O alongside physical disk writes. `ssd_system_scan.py` automatically separates Chromium/Electron IPC-heavy binaries from disk services and shows true host physical disk write rate via `\LogicalDisk(_Total)\Disk Write Bytes/sec`. For exact per-file physical disk attribution on Windows, use Resource Monitor (`resmon` → Disk tab) or elevated Kernel File ETW (e.g., WearWarden).
</details>

<details>
<summary><strong>How do I disable or uninstall the plugin, or run the local test suite?</strong></summary>

- Disable/uninstall anytime in **Antigravity → Customizations → Installed → Antigravity SSD Guard** or run `agy plugin uninstall antigravity-ssd-guard`.
- Run the full cross-platform test suite locally:
  ```bash
  python3 tests/test_ssd_guard.py
  ```
</details>

---

## References & Credits

- Intel CIP `esrv_svc.exe` 11.5 GB/day SSD write discovery (alex8642 / WearWarden): [TechSpot #115168](https://www.techspot.com/news/115168-intel-data-collection-app-caught-writing-115gb-laptop.html)
- Antigravity `LogProgress` fix changelog (`v2.40.1`, `v2.41.1`, `v2.42.0`): [Antigravity Changelog](https://antigravity.google/docs/changelog)
- Upstream Antigravity forum & CLI investigations: [Google AI Developers Forum #208954](https://discuss.ai.google.dev/t/antigravity-is-about-to-kill-my-ssd/208954) · [antigravity-cli#1641](https://github.com/google-antigravity/antigravity-cli/issues/1641)
- Official Antigravity Plugin Spec: [antigravity.google/docs/plugins](https://antigravity.google/docs/plugins)

## License

[MIT](LICENSE)
