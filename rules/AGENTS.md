# SSD Write-Amplification Guard (Temporary Workaround)

Until Google patches Antigravity's `LogProgress` background-task logger from full-file overwrite to incremental append (`O_APPEND`), every background task that emits new stdout/stderr triggers a **full rewrite of its entire `task-*.log` once per second** ($O(T^2)$ SSD write amplification).

Follow these rules on every `run_command` call across all workspaces:

1. **Keep background task stdout near 0 bytes (`O(1)`):**
   - For any daemon (`IsDaemon: true`), long-running command (renders, ML/GPU training, Colab jobs, builds, watchers, test suites), or intentionally backgrounded task (`WaitMsBeforeAsync <= 1000`), **never stream verbose output to stdout/stderr**.
   - Redirect both stdout and stderr directly to a log file (`*> path/to/run.log` in PowerShell, `> path/to/run.log 2>&1` in bash) OR wrap the command with `ssd_safe_run.py` (`~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/ssd_safe_run.py`). OS file writes append sequentially (`O(N)`), keeping Antigravity's `task-*.log` near 0 bytes.
   - Inspect redirected logs with bounded `read_file` ranges or short byte-capped tail commands — never `cat` an unbounded log back into stdout.

2. **Cap search and dump output by bytes AND line length (never line count alone):**
   - `head -n` and `Select-Object -First` only count newlines; a single 245 MB minified JSON/JS line still passes through and inflates `task-*.log`.
   - For `rg`, always include `--max-columns 300 --max-columns-preview --max-filesize 2M` (or use `-l`/`-c`).
   - For `grep -r`, `git grep`, `findstr /s`, or recursive `Select-String`, either redirect output to a file, return filenames/counts only, pipe through a byte cap (`head -c 65536`), or wrap with `ssd_safe_run.py --cap-bytes 65536 --max-line-chars 300 -- <cmd>`.

3. **Bound background task lifetimes:**
   - Always set `NotificationTimeoutSeconds` on finite background commands.
   - Kill completed, hung, or unexpectedly bloated background tasks immediately via `manage_task(kill)`.
   - Never leave recursive searches or noisy watchers running unattended overnight.

4. **Safe diagnostics & cleanup:**
   - Use the `ssd-guard` skill (`ssd_audit.py`, `ssd_patch_check.py`) to audit active task logs, clean stale bloated logs, or verify whether a newer Antigravity release has patched `LogProgress`.
   - Never delete `conversations/*.db`, `state.vscdb`, or `transcript.jsonl`.
