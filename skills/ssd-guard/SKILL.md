---
name: ssd-guard
description: >-
  Audit Antigravity task-*.log bloat, measure live LogProgress SSD write
  amplification, run long/verbose commands and recursive searches with O(1)
  stdout impact, safely clean stale logs, and verify whether an Antigravity
  update has patched the full-file rewrite bug. Use when the user mentions SSD
  wear, disk writes, bloated task logs, runaway background tasks, safe command
  redirection, or checking if the Antigravity SSD bug is fixed.
---

# Antigravity SSD Guard

Mitigates Antigravity's `LogProgress` full-buffer task-log rewrite bug (where background tasks rewrite their entire `task-*.log` once per second on any new output, causing $O(T^2)$ SSD wear) until Google ships an `O_APPEND` patch.

Scripts live in `./scripts/` (`~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/`).

## Quick Start

```bash
# 1. Read-only audit + 4s live write-amplification check
python3 ~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_audit.py --watch 4

# 2. Wrap a long-running/verbose job (renders, ML training, builds, daemons) -> 0 B/s task log
python3 ~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_safe_run.py --log scratch/job.log -- python3 train.py

# 3. Run a recursive search with strict byte + line-width caps (immune to 245 MB JSON lines)
python3 ~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_safe_run.py --cap-bytes 65536 --max-line-chars 300 -- git grep "pattern"
```

*(On Windows, substitute `python` for `python3`.)*

## Workflows

### 1. Audit Disk Impact & Active Runaway Tasks
1. Run [ssd_audit.py](./scripts/ssd_audit.py) with `--watch 4` (read-only).
2. Check **Recently Modified Task Logs** and **Live Write-Amplification Watch**:
   - Any active log >= 2 MB is rewriting >= ~7 GB/hr if trickling every second.
   - If the runaway task belongs to the current conversation, kill it immediately via `manage_task(kill)`.
   - If it belongs to another conversation, report its path, size, and burn rate so the user can cancel that task or restart Antigravity.

### 2. Run Long or Verbose Commands Safely
- **Long/streaming jobs & daemons**: Redirect both stdout and stderr to a file (`*> scratch/run.log` in pwsh; `> scratch/run.log 2>&1` in bash) or wrap with [ssd_safe_run.py](./scripts/ssd_safe_run.py). Inspect progress via bounded `read_file` ranges.
- **Recursive searches**: Never rely on `head -n` or `Select-Object -First` alone (one minified line can be 250+ MB). Use `rg --max-columns 300 --max-columns-preview --max-filesize 2M`, return filenames only (`-l`), or wrap with `ssd_safe_run.py --cap-bytes 65536 --max-line-chars 300 -- <cmd>`.

### 3. Safely Clean Stale Oversized Task Logs
1. Dry-run first (lists inactive `task-*.log` files >= 5 MB and older than 24h):
   ```bash
   python3 ~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_audit.py --clean-stale --min-mb 5 --older-than-hours 24
   ```
2. After user confirmation, pass `--apply` to delete only those inactive `task-*.log` files.
3. **Never** delete `conversations/*.db`, `state.vscdb`, or `transcript.jsonl`.

### 4. Verify If an Antigravity Update Patched the Bug
1. First run passive observation via [ssd_patch_check.py](./scripts/ssd_patch_check.py):
   ```bash
   python3 ~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_patch_check.py --passive --duration 5
   ```
2. For a clean controlled test (~12 MB max SSD cost if unpatched):
   - Launch `--trickle` in background (`WaitMsBeforeAsync: 500`, add `# ssd-guard-ok`):
     `python3 ~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_patch_check.py --trickle --duration 12 # ssd-guard-ok`
   - Immediately run `--measure` synchronously (`WaitMsBeforeAsync: 10000`):
     `python3 ~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_patch_check.py --measure --duration 5`
3. If the verdict is **`PATCHED`**, give the user `[Antigravity SSD Guard](customization://antigravity-ssd-guard)` (or `agy plugin uninstall antigravity-ssd-guard`) so they can disable or uninstall the entire workaround in one click.

## Reference

For write-amplification math, hook behavior, escape hatches, and platform notes (Windows/macOS/Linux), see [REFERENCE.md](./REFERENCE.md).
