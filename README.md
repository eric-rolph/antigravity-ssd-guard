> [!NOTE]
> **Resolved Upstream by Google (Dec 14–15, 2026) — Bug Patched**
>
> Google fixed Antigravity's `LogProgress` full-file rewrite bug (and redundant SQLite step writes) by switching background task logs to incremental append:
> - **Antigravity Desktop App:** Fixed in **[v2.40.1](https://antigravity.google/docs/changelog#rel-hub-2.40.1)** (Dec 14, 2026) and **[v2.41.1+](https://antigravity.google/docs/changelog#rel-hub-2.41.1)** / **v2.42.0+** (Dec 15–17, 2026). *(Avoid interim v2.41.0, which briefly missed the cherry-pick before v2.41.1 restored it.)*
> - **Antigravity CLI (`agy`):** Fixed in **v1.5.31+** (Dec 15, 2026, via `agy update`; latest releases include **v1.5.32–v1.6.1**).
>
> **Recommended next steps:** Update Antigravity / `agy`, **fully restart** any running session (auto-updaters can swap binaries on disk while an older `language_server` process stays active in memory), verify your live install with `ssd_patch_check.py`, optionally clean up old bloated `task-*.log` files with `ssd_audit.py --clean-stale`, and then remove this workaround in one click (`agy plugin uninstall antigravity-ssd-guard`). This repository remains maintained for users on unpatched builds, live update verification, and historical log cleanup.

<p align="center">
  <img src="assets/social-preview.png" alt="Antigravity SSD Guard — Stop Google Antigravity LogProgress O(T^2) SSD Write Amplification" width="100%">
</p>

# Antigravity SSD Guard — Stop Google Antigravity `LogProgress` SSD Write Amplification

[![CI](https://github.com/eric-rolph/antigravity-ssd-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/eric-rolph/antigravity-ssd-guard/actions/workflows/ci.yml)
[![Upstream Bug: Fixed](https://img.shields.io/badge/Upstream%20Bug-Fixed%20(App%202.40.1%2B%20%7C%20CLI%201.5.31%2B)-10B981.svg)](https://antigravity.google/docs/changelog)
[![License: MIT](https://img.shields.io/badge/License-MIT-0EA5E9.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-0F766E.svg)](#quick-install-30-seconds)
[![Python](https://img.shields.io/badge/Python-3.10%2B%20(Zero%20Deps)-3776AB.svg)](#standalone-cli-tools-no-plugin-required)
[![Antigravity Plugin](https://img.shields.io/badge/Antigravity-Plugin%20%2B%20Skill%20%2B%20Hooks-10B981.svg)](#four-layers-of-protection)

**A drop-in Google Antigravity plugin, skill, lifecycle hook suite, live disk-write auditor, and patch verifier built as a temporary shield against Antigravity's `LogProgress` $O(T^2)$ SSD write amplification — now resolved upstream in App v2.40.1 / v2.41.1+ and CLI v1.5.31+.**

> **Background:** As documented in [Google AI Developers Forum #208954 ("Antigravity is about to kill my SSD")](https://discuss.ai.google.dev/t/antigravity-is-about-to-kill-my-ssd/208954) and [antigravity-cli#1641](https://github.com/google-antigravity/antigravity-cli/issues/1641), earlier builds (`macOS v2.36.0–v2.37.0`, `agy CLI <= v1.5.30`, `Windows Desktop <= v2.40.0`) polled active `run_command` buffers once per second and called `LogProgress` to **overwrite the entire `.system_generated/tasks/task-*.log` file from byte 0** instead of appending — causing **10,000x–70,000x+ write amplification** (up to **~210 TB** over 46 hours on a 245 MB single-line JSON match).
>
> **Current status:** Fixed in Antigravity Desktop **v2.40.1** / **v2.41.1+** (empirically verified on Windows **v2.42.0** at **1.1x** writes) and CLI **`agy` v1.5.31+**. Keep or run these standalone tools if you are still on an older release, want to verify your running binary is patched, or need to clean up oversized historical `task-*.log` files left behind before updating.

---

## Quick Install (Unpatched Builds Only — 30 Seconds)

If you are already on **Antigravity App v2.40.1 / v2.41.1+ (`v2.42.0+`)** or **CLI `agy` v1.5.31+**, you do **not** need the full guardrail plugin unless you want strict log-size capping — use [the standalone scripts below](#standalone-cli-tools-no-plugin-required) to verify your build and clean old logs.

For unpatched builds (or shared/enterprise environments awaiting rollout), all four layers (rules, hooks, skill, scripts) live in **one self-contained plugin**, so once updated you can **disable or uninstall the entire workaround in one click** without touching `~/.gemini/GEMINI.md` or any repo.

### Option 1: Antigravity CLI (`agy`) — Recommended

```bash
agy plugin install https://github.com/eric-rolph/antigravity-ssd-guard
```

### Option 2: Antigravity App / IDE (Global Install across All Workspaces)

**macOS / Linux:**
```bash
git clone https://github.com/eric-rolph/antigravity-ssd-guard.git ~/.gemini/config/plugins/antigravity-ssd-guard
```

**Windows (PowerShell):**
```powershell
git clone https://github.com/eric-rolph/antigravity-ssd-guard.git "$env:USERPROFILE\.gemini\config\plugins\antigravity-ssd-guard"
```

Reload or start your next conversation — Antigravity automatically discovers `~/.gemini/config/plugins/antigravity-ssd-guard/` across all workspaces.

### Option 3: Workspace-Only Install

Clone into `.agents/plugins/antigravity-ssd-guard` inside any single project repository.

---

## Check Your Machine Right Now (Read-Only Audit)

You can inspect your existing `task-*.log` files and measure live `language_server` write amplification immediately — zero third-party dependencies (Python 3.10+ stdlib only):

```bash
# macOS / Linux
python3 ~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_audit.py --watch 4

# Windows (PowerShell)
python "$env:USERPROFILE\.gemini\config\plugins\antigravity-ssd-guard\skills\ssd-guard\scripts\ssd_audit.py" --watch 4
```

Example real output from an **unpatched** Antigravity **v2.40.0** session on Windows:

```text
=== Antigravity SSD Guard Audit ===
Platform: Windows | Scanned 7014 task logs in 83.1 ms
Total size: 886.85 MB | >=1 MB: 115 | >=5 MB: 33 | >=20 MB: 11

--- Running language_server Processes ---
PID=30560  version=2.40.0  WriteTransfer=62.29 GB  ReadTransfer=1622.66 GB

--- Live Write-Amplification Watch (3.06s) ---
language_server write delta: 1.909 MB | total task-log growth: 76 B | amplification ratio: 26342.8x
  GROWING: 1.41 MB (+76 B, ~4.95 GB/hr)  ...\brain\<id>\.system_generated\tasks\task-1733.log
```

And the same audit on a **patched** Antigravity **v2.42.0** session on Windows even while a 1.15 GB task log is actively growing:

```text
--- Running language_server Processes ---
PID=56620  version=2.42.0  WriteTransfer=24.01 GB  ReadTransfer=409.42 GB

--- Live Write-Amplification Watch (4.13s) ---
language_server write delta: 2.305 MB | total task-log growth: 2252605 B | amplification ratio: 1.1x
  GROWING: 1159.48 MB (+2252605 B, ~4076.29 GB/hr)  ...\brain\<id>\.system_generated\tasks\task-134.log
```

*(Note that even after the `O_APPEND` fix drops write amplification from tens-of-thousands-x down to ~1.1x, noisy tasks can still accumulate large single log files linearly — `ssd_audit.py --clean-stale` and `ssd_safe_run.py` remain helpful if you want to reclaim disk space or cap run logs.)*

---

## Why Quadratic $O(T^2)$ Write Amplification Happens

For any background task with an initial output burst $B$ bytes and steady output rate $R$ bytes/sec over duration $T$ seconds, rewriting the full `task-*.log` buffer once per second produces:

$$\text{Total SSD Writes} \approx B \cdot T + \frac{1}{2} R \cdot T^2$$

| Real-World Trigger | Final `task-*.log` Size | Duration | Expected (`O_APPEND`) | Actual (`LogProgress` Rewrite) |
| :--- | ---: | ---: | ---: | ---: |
| `grep -r ... \| head -n 60` hitting a 245 MB minified JSON line | 1.71 GB | 46.6 h | 1.71 GB | **~210 TB** |
| Long Blender Cycles render / ML GPU training (20 KB/s stdout) | 72 MB | 1.0 h | 72 MB | **~130 GB** |
| Dev server / file watcher emitting 1 log line/s after 5 MB warmup | 5 MB | 10.0 h | 5 MB | **~180 GB** |
| **Same job redirected to a file (`*> run.log` or `ssd_safe_run.py`)** | **~0 KB** | **46.6 h** | **Exact output size (`O(N)`)** | **~0 B from `LogProgress`** |

> **Why `head -n` and `Select-Object -First` don't save you:** Line-count limiters only count `\n` characters. A single 245 MB minified JSON/JS/bundle line passes straight through `head -n 60` intact and turns every subsequent 1-byte tick into a 245+ MB disk overwrite.

---

## Four Layers of Protection

```mermaid
flowchart LR
    A["Agent calls run_command"] --> B["Layer 1: Always-On Rules<br/>(rules/AGENTS.md)"]
    B --> C["Layer 2: PreToolUse Hook<br/>(blocks unredirected daemons,<br/>bg launches & unbounded searches)"]
    C -->|Safe O(1) stdout| D["Sequential OS Log File<br/>or Byte-Capped Output"]
    C -->|Spills to background| E["Layer 3: PreInvocation &<br/>SessionStart Live Watchdog<br/>(alerts if task-*.log >= 2 MB)"]
    E --> F["Layer 4: /ssd-guard Skill & CLI<br/>(ssd_audit, ssd_safe_run, ssd_patch_check)"]
```

| Layer | Component | What It Does | Overhead |
| :--- | :--- | :--- | :--- |
| **1. Always-On Rules** | [`rules/AGENTS.md`](rules/AGENTS.md) | Teaches every agent in every workspace to redirect verbose/background output to files (`O(N)` sequential append), cap searches by bytes & line width, and kill stale tasks. | ~35 lines in rules budget |
| **2. Mechanical Pre-Flight Guard** | [`hooks.json`](hooks.json) + [`scripts/ssd_guard_hook.py`](scripts/ssd_guard_hook.py) | `PreToolUse` on `run_command` blocks: **(a)** unredirected `IsDaemon: true`, **(b)** unredirected intentional background launches (`WaitMsBeforeAsync <= 1000`), and **(c)** unbounded recursive searches (`rg`, `grep -r`, `git grep`, `findstr /s`, recursive `Select-String`) — returning an exact safe rewrite. | < 15 ms, **0 disk writes** |
| **3. Live Active-Log Watchdog** | `PreInvocation` & `SessionStart` hooks | Monitors active `task-*.log` files (`>= 2 MB` and recently modified). Injects a severity-bucketed debounced alert (2 / 5 / 10 / 25 / 50 / 100+ MB) with projected GB/hr burn rate so runaway tasks are killed immediately. | < 1 ms per turn (**0 disk writes** when clean) |
| **4. Skill & CLI Tooling** | [`skills/ssd-guard/`](skills/ssd-guard/SKILL.md) | Invoke `/ssd-guard` in chat (or run scripts directly) to audit disk impact, safely wrap commands, dry-run clean stale logs, and verify whether Google patched a newer Antigravity version. | On demand |

---

## Standalone CLI Tools (No Plugin Required)

All three scripts in [`skills/ssd-guard/scripts/`](skills/ssd-guard/scripts/) use Python 3.10+ stdlib only and work on **macOS, Windows, and Linux**:

### 1. `ssd_audit.py` — Audit, Watch Live Amplification & Safely Clean Stale Logs

```bash
# Read-only inventory + 4-second live write-amplification meter
python3 skills/ssd-guard/scripts/ssd_audit.py --watch 4

# Dry-run: list inactive task-*.log files >= 5 MB and older than 24h
python3 skills/ssd-guard/scripts/ssd_audit.py --clean-stale --min-mb 5 --older-than-hours 24

# Apply cleanup (strictly deletes ONLY inactive task-<digits>.log inside .system_generated/tasks/)
# NEVER touches conversations/*.db, state.vscdb, or transcript.jsonl
python3 skills/ssd-guard/scripts/ssd_audit.py --clean-stale --min-mb 5 --older-than-hours 24 --apply
```

### 2. `ssd_safe_run.py` — `O(1)`-Stdout Job Wrapper & Byte/Column-Capped Search Runner

```bash
# Mode A: Long renders, ML training, builds, watchers, daemons
# Streams full stdout+stderr sequentially to job.log (O(N)); keeps Antigravity task-*.log at 0 B while running,
# then prints a bounded (<4 KB) exit summary + last 25 lines on completion.
python3 skills/ssd-guard/scripts/ssd_safe_run.py --log scratch/train.log -- python3 train.py

# Mode B: Recursive searches immune to 245 MB single-line minified JSON files
# Reads in fixed 8 KB chunks, truncates every line to 300 chars, and terminates cleanly at 64 KB total output.
python3 skills/ssd-guard/scripts/ssd_safe_run.py --cap-bytes 65536 --max-line-chars 300 -- git grep "pattern"
```

### 3. `ssd_patch_check.py` — Verify Your Antigravity Version Is Patched

After updating Antigravity (and restarting any already-running sessions), verify that `LogProgress` uses incremental `O_APPEND`:

```bash
# Passive check (watches any active background task; 0 bytes written by probe)
python3 skills/ssd-guard/scripts/ssd_patch_check.py --passive --duration 5

# Optional: isolate a specific background trickle log path when measuring
python3 skills/ssd-guard/scripts/ssd_patch_check.py --measure --duration 5 --probe-log <path-to-task.log>
```

Or ask Antigravity in chat:
> *"Run a patch verification check to see if Antigravity fixed the LogProgress SSD bug"*

It runs a controlled micro-probe (~1 MB burst + 2 B/s trickle for 12s — max **~12 MB** total SSD cost even if unpatched) while sampling `language_server` write bytes, outputting a clear **`UNPATCHED`** or **`PATCHED`** verdict.

---

## One-Click Removal Once Verified Patched

Once you have updated to **Antigravity App v2.40.1 / v2.41.1+** or **CLI `agy` v1.5.31+** (and `ssd_patch_check.py` reports **`PATCHED`**), remove everything cleanly in one step:

- **Antigravity App / IDE:** Open **Customizations → Installed → Antigravity SSD Guard** and click **Disable** or **Uninstall**.
- **Antigravity CLI:**
  ```bash
  agy plugin uninstall antigravity-ssd-guard
  ```
- **Manual clone:** Delete `~/.gemini/config/plugins/antigravity-ssd-guard` (or `~/.gemini/config/plugins/ssd-guard`).

---

## FAQ & Troubleshooting

<details>
<summary><strong>Which Antigravity versions are affected vs. fixed?</strong></summary>

All three platforms (macOS, Linux, Windows) were affected through **Antigravity Desktop v2.40.0** and **`agy` CLI v1.5.30**. Google shipped incremental append (`O_APPEND`) and SQLite step-deduplication fixes in:
- **Antigravity Desktop App:** **v2.40.1** (Dec 14, 2026) and **v2.41.1+** / **v2.42.0+** (Dec 15–17, 2026). *(Note: interim v2.41.0 briefly shipped without the cherry-pick; update to v2.41.1+.)*
- **Antigravity CLI (`agy`):** **v1.5.31+** (Dec 15, 2026, via `agy update`).

Because Antigravity rolls out updates gradually and auto-updaters can replace binaries on disk while an older `language_server` or `agy` process remains running in memory, always **fully restart** Antigravity / `agy` after updating and optionally confirm with `ssd_patch_check.py`.
</details>

<details>
<summary><strong>How do I temporarily bypass the PreToolUse hook for a specific command?</strong></summary>

Append `# ssd-guard-ok` to the command line (or set `SSD_GUARD_BYPASS=1`). Invocations of `ssd_safe_run.py`, `ssd_audit.py`, and `ssd_patch_check.py` are exempted automatically.
</details>

<details>
<summary><strong>Is it safe to delete old <code>task-*.log</code> files?</strong></summary>

Yes for **inactive** historical logs (e.g., older than 24 hours). Never delete `conversations/*.db`, `state.vscdb`, or `transcript.jsonl`. `ssd_audit.py --clean-stale` enforces a strict filename (`^task-\d+\.log$`) and parent-directory (`.system_generated/tasks/`) allowlist and defaults to dry-run.
</details>

<details>
<summary><strong>Why does <code>Antigravity.exe --type=renderer</code> show high WriteTransferCount on Windows?</strong></summary>

Windows `Win32_Process.WriteTransferCount` includes inter-process pipe/Mojo IPC I/O in addition to physical disk writes, so Electron renderer processes naturally show large counts. Focus SSD write-amplification diagnostics on `language_server.exe` write deltas correlated with growing `task-*.log` files (which `ssd_audit.py --watch` and `ssd_patch_check.py` measure directly).
</details>

<details>
<summary><strong>How do I run the test suite locally?</strong></summary>

```bash
python3 tests/test_ssd_guard.py
```
Covers 12 test groups: manifest schema validation, 69 `PreToolUse` unit/bypass/redirection cases, Windows trailing-backslash quote masking & ReDoS protection, `PreInvocation` zero-write & debounce invariants, native `hooks.json` shell execution (`sh -c` / `cmd /c`), `ssd_safe_run.py` log/byte-cap/Ctrl-C edge cases, `ssd_audit.py` Win32 `ctypes` handle signatures, Linux `proc` & cleanup invariants, and `ssd_patch_check.py` `--probe-log` isolation & verdict classification.
</details>

---

## References & Credits

- Official Antigravity fix release notes: [Antigravity Changelog (`v2.40.1`, `v2.41.1`, `v2.42.0`)](https://antigravity.google/docs/changelog) (CLI `agy` fixed in `v1.5.31+`)
- Upstream bug report & forensic investigation: [Google AI Developers Forum #208954 — *Antigravity is about to kill my SSD*](https://discuss.ai.google.dev/t/antigravity-is-about-to-kill-my-ssd/208954)
- CLI bug tracker & cross-platform measurements: [google-antigravity/antigravity-cli#1641](https://github.com/google-antigravity/antigravity-cli/issues/1641)
- Official Antigravity Plugin Documentation: [antigravity.google/docs/plugins](https://antigravity.google/docs/plugins)

## License

[MIT](LICENSE)
