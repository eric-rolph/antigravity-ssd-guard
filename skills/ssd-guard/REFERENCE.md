# Antigravity SSD Guard — Technical Reference

## Upstream Resolution Status (Dec 14–15, 2026)

Google resolved the `LogProgress` full-file rewrite bug and redundant SQLite step-save amplification by switching background task logs to incremental `O_APPEND` writes:

- **Antigravity Desktop App:** Fixed in **[v2.40.1](https://antigravity.google/docs/changelog#rel-hub-2.40.1)** (Dec 14, 2026) and **[v2.41.1+](https://antigravity.google/docs/changelog#rel-hub-2.41.1)** / **v2.42.0+** (Dec 15–17, 2026). *(Interim v2.41.0 briefly shipped without the cherry-pick before v2.41.1 restored it; live watch on Windows `language_server` v2.42.0 confirmed a `1.1x` write ratio on a 1.15 GB active `task-*.log`.)*
- **Antigravity CLI (`agy`):** Fixed in **v1.5.31+** (Dec 15, 2026; newer releases `v1.5.32–v1.6.1` continue incremental append and summary checkpointing).
- **Post-update caveat:** Auto-updaters can replace binaries on disk while an older `language_server` or `agy` process stays active in memory — always restart running sessions before verifying with `ssd_patch_check.py`.

## Root Cause & Write-Amplification Math

Reported in [Google AI Developers Forum #208954](https://discuss.ai.google.dev/t/antigravity-is-about-to-kill-my-ssd/208954) and [antigravity-cli#1641](https://github.com/google-antigravity/antigravity-cli/issues/1641), and reproduced across Antigravity Desktop 2.36.0, 2.37.0, 2.40.0 (macOS & Windows) and `agy` CLI 1.5.11–1.5.30 (Linux/macOS/Windows):

- When a `run_command` transitions into a background task, Antigravity's `language_server` polls accumulated stdout/stderr once per second.
- If **any** new bytes arrived since the previous tick, it invokes `LogProgress` with the **entire accumulated buffer**, overwriting `brain/<conversation-id>/.system_generated/tasks/task-<n>.log` from byte 0 instead of using incremental `O_APPEND`.

### Quadratic SSD Wear Formula

For a task with initial burst $B$ bytes and steady output trickle $R$ bytes/sec over duration $T$ seconds:

$$\text{Total SSD Writes} \approx B \cdot T + \frac{1}{2} R \cdot T^2$$

| Scenario | Final `task-*.log` Size | Runtime | Expected Append Writes | Actual Full-Rewrite Writes |
| :--- | ---: | ---: | ---: | ---: |
| Minified JSON match (245 MB) + trickle | 1.71 GB | 46.6 h | 1.71 GB | ~210 TB |
| Long Cycles render / ML training (20 KB/s stdout) | 72 MB | 1.0 h | 72 MB | ~130 GB |
| Dev server emitting 1 log line/s after 5 MB warmup | 5 MB | 10.0 h | 5 MB | ~180 GB |
| Redirected to file (`*> scratch/run.log` / `> run.log 2>&1`) | ~0 KB | 46.6 h | Exact output size (`O(N)`) | **~0 B** from `LogProgress` |

## Hook Architecture (`hooks.json` + `scripts/ssd_guard_hook.py`)

| Hook Event | Scope | Overhead | Behavior |
| :--- | :--- | :--- | :--- |
| `PreToolUse` (`run_command`) | Every shell call | < 15 ms (0 disk writes) | Denies unredirected `IsDaemon: true`, unredirected `WaitMsBeforeAsync <= 1000`, and unbounded recursive searches (`rg`, `grep -r`, `git grep`, `findstr /s`, recursive `Select-String`). |
| `PreInvocation` | Current session | < 1 ms (0 disk writes when clean) | Scans current conversation's `.system_generated/tasks/task-*.log` for active files >= 2 MB modified within 180s. Injects a debounced `systemMessage` (once per severity bucket: 2, 5, 10, 25, 50, 100, 250, 500, 1024 MB) stored in `scratch/.ssd_guard_state.json`. |
| `SessionStart` | All sessions | ~55 ms (0 disk writes) | Scans `~/.gemini/antigravity*/brain/*/.system_generated/tasks/` (1.5s budget) for any active log >= 2 MB modified within 120s so cross-conversation SSD burners surface immediately. |

### Cross-Platform Hook Invocation

`hooks.json` uses a zero-config fallback chain that works cleanly in both POSIX `sh -c` (macOS/Linux) and Windows `cmd /c`:

```text
python scripts/ssd_guard_hook.py --event <Event> || python3 scripts/ssd_guard_hook.py --event <Event> || py -3 scripts/ssd_guard_hook.py --event <Event>
```

- On Windows with `python` (Python 3.x) on PATH, `python` succeeds immediately (avoiding the Windows Store `python3` alias stub).
- On macOS/Linux where only `python3` exists (or legacy systems where `python` is Python 2.7, which exits at compile-time syntax check before reading `stdin`), `|| python3` runs with intact `stdin` and exits `0`.
- On Windows with only the Python launcher (`py -3`), the final fallback runs seamlessly.

### Controlled Bypass (Only When Needed)

- Append `# ssd-guard-ok` to a command (or set `SSD_GUARD_BYPASS=1`) to bypass `PreToolUse` checks intentionally—for example, when running `ssd_patch_check.py --trickle`.
- Invocations of `ssd_safe_run.py`, `ssd_audit.py`, and `ssd_patch_check.py` are automatically exempted.

## Platform Notes

- **Windows**: `ssd_audit.py` and `ssd_patch_check.py` query `language_server.exe` via Win32 `GetProcessIoCounters` (`ctypes` with explicit `wintypes.HANDLE` `argtypes`/`restype` to prevent 64-bit handle truncation) and `Win32_Process`. Note that Chromium renderer `Antigravity.exe` processes report high `WriteTransferCount` due to Mojo IPC pipes; focus SSD diagnostics on `language_server.exe` and `task-*.log` growth.
- **Linux**: Reads `/proc/<pid>/io` (`write_bytes` and `wchar`) and `/proc/<pid>/cmdline` natively in Python.
- **macOS**: Locates `language_server` via `ps`; macOS restricts unprivileged per-process disk write counters, so pair `--trickle` with Activity Monitor ("Bytes Written") or `sudo fs_usage -w -f filesys language_server`.

## Safe Removal After Patch

Because all four layers (rules, hooks, skill, scripts) are bundled in the `antigravity-ssd-guard` plugin:

1. Update Antigravity App (`>= 2.40.1` or `>= 2.41.1`) / CLI (`>= 1.5.31`) and restart running sessions, then verify with `ssd_patch_check.py --trickle` + `--measure` (use `--probe-log <path>` to isolate a specific task log when other logs are active).
2. Run `agy plugin uninstall antigravity-ssd-guard` or disable/uninstall **Antigravity SSD Guard** in Antigravity Customizations.
3. No manual edits were made to `~/.gemini/GEMINI.md` or any project repository.
