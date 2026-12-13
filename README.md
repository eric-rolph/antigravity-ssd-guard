<p align="center">
  <img src="assets/social-preview.png" alt="Antigravity SSD Guard — Stop Google Antigravity LogProgress O(T^2) SSD Write Amplification" width="100%">
</p>

# Antigravity SSD Guard — Stop Google Antigravity `LogProgress` SSD Write Amplification

[![CI](https://github.com/eric-rolph/antigravity-ssd-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/eric-rolph/antigravity-ssd-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-0EA5E9.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-0F766E.svg)](#installation)
[![Python](https://img.shields.io/badge/Python-3.10%2B%20(Zero%20Deps)-3776AB.svg)](#standalone-cli-tools-no-plugin-required)
[![Antigravity Plugin](https://img.shields.io/badge/Antigravity-Plugin%20%2B%20Skill%20%2B%20Hooks-10B981.svg)](#four-layers-of-protection)

**A temporary, drop-in Google Antigravity plugin, skill, lifecycle hook suite, live disk-write auditor, and patch verifier that stops Antigravity's `LogProgress` background task logger from burning through your NVMe / SSD lifespan (TBW) until Google patches it to `O_APPEND`.**

> **What's happening?** As documented in [Google AI Developers Forum #208954 ("Antigravity is about to kill my SSD")](https://discuss.ai.google.dev/t/antigravity-is-about-to-kill-my-ssd/208954), whenever a background `run_command` emits new stdout/stderr, Antigravity's `language_server` polls the buffer once per second and calls `LogProgress` to **overwrite the entire `.system_generated/tasks/task-*.log` file from byte 0** instead of appending.
>
> Confirmed unpatched across **macOS (v2.36.0, v2.37.0)**, **Linux (`agy` CLI v1.5.30)**, and **Windows (v2.40.0)** — where even a 76-byte trickle on a 1.4 MB log triggers **10,000x–36,000x write amplification**, and a 245 MB single-line JSON match left running for 46 hours wrote **~210 TB** (~20% of a new SSD's rated lifespan).

---

## Quick Install (30 Seconds)

All four layers (rules, hooks, skill, scripts) live in **one self-contained plugin**, so when Google releases a fix you can **disable or uninstall the entire workaround in one click** without touching `~/.gemini/GEMINI.md` or any repo.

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

Example real output from an unpatched Antigravity **v2.40.0** session on Windows:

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

### 3. `ssd_patch_check.py` — Verify When Google Ships the Fix

After updating Antigravity, test whether `LogProgress` has switched to incremental `O_APPEND`:

```bash
# Passive check (watches any active background task; 0 bytes written by probe)
python3 skills/ssd-guard/scripts/ssd_patch_check.py --passive --duration 5
```

Or ask Antigravity in chat:
> *"Run a patch verification check to see if Antigravity fixed the LogProgress SSD bug"*

It runs a controlled micro-probe (~1 MB burst + 2 B/s trickle for 12s — max **~12 MB** total SSD cost even if unpatched) while sampling `language_server` write bytes, outputting a clear **`UNPATCHED`** or **`PATCHED`** verdict.

---

## One-Click Removal Once Google Patches the Bug

When `ssd_patch_check.py` reports **`PATCHED`**, remove everything cleanly in one step:

- **Antigravity App / IDE:** Open **Customizations → Installed → Antigravity SSD Guard** and click **Disable** or **Uninstall**.
- **Antigravity CLI:**
  ```bash
  agy plugin uninstall antigravity-ssd-guard
  ```
- **Manual clone:** Delete `~/.gemini/config/plugins/antigravity-ssd-guard`.

---

## FAQ & Troubleshooting

<details>
<summary><strong>Does this bug affect Windows and Linux, or only macOS?</strong></summary>

All three platforms are affected. It was originally reported on macOS (Antigravity v2.36.0 & v2.37.0), independently reproduced on Linux (`agy` CLI v1.5.30), and empirically confirmed on Windows (Antigravity Desktop v2.40.0). Every platform uses the same `~/.gemini/antigravity*/brain/<id>/.system_generated/tasks/task-*.log` layout.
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
Covers manifest schema validation, 32 `PreToolUse` test cases, `PreInvocation` zero-write & debounce invariants, native `hooks.json` shell execution (`sh -c` / `cmd /c`), `ssd_safe_run.py` 5 MB single-line truncation, `ssd_audit.py` protected-file cleanup invariants, and `ssd_patch_check.py` verdict classification.
</details>

---

## References & Credits

- Upstream bug report & forensic investigation: [Google AI Developers Forum #208954 — *Antigravity is about to kill my SSD*](https://discuss.ai.google.dev/t/antigravity-is-about-to-kill-my-ssd/208954)
- Official Antigravity Plugin Documentation: [antigravity.google/docs/plugins](https://antigravity.google/docs/plugins)

## License

[MIT](LICENSE)
