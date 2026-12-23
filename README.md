# Antigravity SSD Guard

> **Google has fixed this bug. If your Antigravity is up to date, you don't need this plugin.**
> [Check your version](#do-you-still-need-this).

Google Antigravity had a bug that rewrote a background task's whole log file every second, which could write
terabytes to an SSD. This plugin worked around it. What is still useful is its three scripts: they
check whether your install has the fix, find and clean up huge old logs, and keep noisy jobs out of the log.

[![CI](https://github.com/eric-rolph/antigravity-ssd-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/eric-rolph/antigravity-ssd-guard/actions/workflows/ci.yml)
[![Upstream Bug: Fixed](https://img.shields.io/badge/Upstream%20Bug-Fixed%20(App%202.40.1%2B%20%7C%20CLI%201.5.31%2B)-10B981.svg)](https://antigravity.google/docs/changelog)
[![License: MIT](https://img.shields.io/badge/License-MIT-0EA5E9.svg)](LICENSE)
[![Platforms](https://img.shields.io/badge/Platform-macOS%20%7C%20Windows%20%7C%20Linux-0F766E.svg)](#install-the-guard-unfixed-versions-only)
[![Python](https://img.shields.io/badge/Python-3.10%2B%20(Zero%20Deps)-3776AB.svg)](#the-three-scripts)
[![Antigravity Plugin](https://img.shields.io/badge/Antigravity-Plugin%20%2B%20Skill%20%2B%20Hooks-10B981.svg)](#what-the-guard-does)

## Do you still need this?

| Your version | Has the fix? | What to do |
| --- | --- | --- |
| Desktop app **2.41.1 or newer**, or **2.40.1** | Yes | [Finish the update](#after-you-update) |
| Desktop app **2.41.0** | No | Update. This version briefly missed the fix |
| Desktop app **2.40.0 or older** | No | Update. If you can't, [install the guard](#install-the-guard-unfixed-versions-only) |
| Command line (`agy`) **1.5.31 or newer** | Yes | [Finish the update](#after-you-update) |
| Command line (`agy`) **1.5.30 or older** | No | Run `agy update`. If you can't, [install the guard](#install-the-guard-unfixed-versions-only) |

The desktop fix came out on Dec 14, 2026 and returned in 2.41.1 on Dec 15. The command-line fix came out on
Dec 15. See Google's [changelog](https://antigravity.google/docs/changelog).

**On Windows desktop 2.42.0, check your own install.** We measured normal writes there
([1.1x](#check-for-the-fix)), but
[one user reported](https://github.com/google-antigravity/antigravity-cli/issues/1641#issuecomment-7917787405)
high writes on the same version on Dec 21. A maintainer
[asked for a separate report](https://github.com/google-antigravity/antigravity-cli/issues/1641#issuecomment-7928711483)
about it.

## After you update

1. **Fully restart Antigravity or `agy`.** The updater can replace the program on disk while the old one keeps
   running in memory, bug included.
2. **[Check for the fix](#check-for-the-fix).**
3. **[Clean up old logs](#clean-up-old-logs)** if you want the disk space back.
4. **[Remove the guard](#remove-the-guard)** if you installed it.

## The three scripts

They need Python 3.10 or newer and nothing else. You don't need the plugin. Get them with:

```bash
git clone https://github.com/eric-rolph/antigravity-ssd-guard.git
cd antigravity-ssd-guard
```

On Windows, type `python` instead of `python3`. If you installed the plugin, the scripts are already in
`~/.gemini/config/plugins/antigravity-ssd-guard/skills/ssd-guard/scripts/`.

### Check for the fix

While a background task is running in Antigravity, watch the real writes for 4 seconds. This only reads:

```bash
python3 skills/ssd-guard/scripts/ssd_audit.py --watch 4
```

Look at the **amplification ratio**: how much was written, compared with how much the log grew. These are
real results from Windows:

| Version | Ratio | Written for how much log |
| --- | --- | --- |
| 2.40.0, with the bug | **26342.8x** | 1.909 MB for 76 B |
| 2.42.0, fixed | **1.1x** | 2.305 MB for 2252605 B |

<details>
<summary>The full output of both runs</summary>

Desktop 2.40.0, with the bug:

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

Desktop 2.42.0, fixed, while a 1.15 GB log was growing:

```text
--- Running language_server Processes ---
PID=56620  version=2.42.0  WriteTransfer=24.01 GB  ReadTransfer=409.42 GB

--- Live Write-Amplification Watch (4.13s) ---
language_server write delta: 2.305 MB | total task-log growth: 2252605 B | amplification ratio: 1.1x
  GROWING: 1159.48 MB (+2252605 B, ~4076.29 GB/hr)  ...\brain\<id>\.system_generated\tasks\task-134.log
```

</details>

For a verdict instead of a ratio:

```bash
python3 skills/ssd-guard/scripts/ssd_patch_check.py --passive --duration 5
```

| Verdict | Meaning |
| --- | --- |
| `PATCHED` | The log is being added to, not rewritten. You can remove the guard |
| `UNPATCHED` | The bug is still there. Restart, update, or keep the guard |
| `NO_ACTIVE_TASK` or `INCONCLUSIVE` | It needs one background task that is writing to a log of at least 256 KB, and no other busy tasks. Try again then |
| `UNSUPPORTED_IO_COUNTER` | It could not read the write counters. This is always the result on macOS, and when no `language_server` process is running |

**On macOS**, watch **Bytes Written** in Activity Monitor instead, or run
`sudo fs_usage -w -f filesys language_server`.

**For a controlled test,** install the plugin and ask Antigravity in chat:

> *"Run a patch verification check to see if Antigravity fixed the LogProgress SSD bug"*

It writes about 1 MB, then 2 bytes a second for 12 seconds, and measures the result. Even with the bug, that costs
at most about **12 MB** of writes. The [skill](skills/ssd-guard/SKILL.md) has the same steps for doing it by hand.
If other tasks are running, `--probe-log <path-to-task.log>` with `--measure` picks out the right log.

### Clean up old logs

Updating stops the rewriting, but doesn't delete the big logs left behind. List them first. This deletes nothing:

```bash
python3 skills/ssd-guard/scripts/ssd_audit.py --clean-stale --min-mb 5 --older-than-hours 24
```

Then add `--apply` to delete them:

```bash
python3 skills/ssd-guard/scripts/ssd_audit.py --clean-stale --min-mb 5 --older-than-hours 24 --apply
```

**Deleted logs do not go to the recycle bin.** The script deletes only inactive files named `task-<digits>.log`
inside `.system_generated/tasks/`. If you clean up by hand, never delete `conversations/*.db`, `state.vscdb` or
`transcript.jsonl`.

### Run noisy jobs safely

This helps on any version. The fix stops the rewriting, but a noisy task can still build up a very large log.

For a long render, training run, build or server, send the output to a file:

```bash
python3 skills/ssd-guard/scripts/ssd_safe_run.py --log scratch/train.log -- python3 train.py
```

You can also redirect the output yourself: `*> run.log` in PowerShell, or `> run.log 2>&1` in bash.

With the script, Antigravity's own log stays at 0 B while the job runs. At the end you get a short summary (under 4 KB) with the
last 25 lines. The file stops at 200 MB unless you change `--max-log-mb` (0 means no limit).

For a search through many files, limit the output:

```bash
python3 skills/ssd-guard/scripts/ssd_safe_run.py --cap-bytes 65536 --max-line-chars 300 -- git grep "pattern"
```

It cuts every line to 300 characters and stops at 64 KB in total.

> **`head -n` and `Select-Object -First` don't protect you.** They count lines, and a single line of minified
> JSON can be 245 MB. It passes straight through `head -n 60`.

## Install the guard (unfixed versions only)

**Command line (recommended):**

```bash
agy plugin install https://github.com/eric-rolph/antigravity-ssd-guard
```

**Desktop app or IDE, macOS and Linux:**

```bash
git clone https://github.com/eric-rolph/antigravity-ssd-guard.git ~/.gemini/config/plugins/antigravity-ssd-guard
```

**Desktop app or IDE, Windows (PowerShell):**

```powershell
git clone https://github.com/eric-rolph/antigravity-ssd-guard.git "$env:USERPROFILE\.gemini\config\plugins\antigravity-ssd-guard"
```

Then reload, or start a new conversation. Antigravity finds the plugin by itself, in every workspace.

This install doesn't change `~/.gemini/GEMINI.md` or any project, so it comes out cleanly.

**One project only:** clone it into `.agents/plugins/antigravity-ssd-guard` inside that project.

### Remove the guard

- **Command line:** run `agy plugin uninstall antigravity-ssd-guard`.
- **App or IDE:** open **Customizations → Installed → Antigravity SSD Guard**, then press **Disable** or
  **Uninstall**.
- **Manual clone:** delete the folder `~/.gemini/config/plugins/antigravity-ssd-guard` (or
  `~/.gemini/config/plugins/ssd-guard`).

## What the guard does

It has four layers:

- **Rules** tell every agent to send long output to a file, limit searches and stop old tasks. See
  [`rules/AGENTS.md`](rules/AGENTS.md).
- **A command check** blocks risky commands before they run, and suggests a safe version. See
  [`hooks.json`](hooks.json) and [`scripts/ssd_guard_hook.py`](scripts/ssd_guard_hook.py).
- **A log watchdog** warns the agent when an active log reaches 2 MB, and again as it grows, with the projected GB
  per hour. It uses the same hooks.
- **A skill:** type `/ssd-guard` in chat to check, clean up or run something safely. See
  [`SKILL.md`](skills/ssd-guard/SKILL.md).

**The command check blocks** background programs and background launches (`IsDaemon: true`, or
`WaitMsBeforeAsync <= 1000`) whose output isn't sent to a file, and recursive searches with no output limit: `rg`,
`grep -r`, `git grep`, `findstr /s` and recursive `Select-String`.

**To let one command through,** add `# ssd-guard-ok` to the end of it, or set `SSD_GUARD_BYPASS=1`. The three
scripts are always allowed.

**It costs little:** under 15 ms per command and under 1 ms per turn, with no disk writes unless it has something to
warn about. The [technical reference](skills/ssd-guard/REFERENCE.md) has the details.

## What the bug did

While a background command ran, Antigravity checked its output once a second. If there was anything new, the
`LogProgress` function wrote the **whole** `task-*.log` file again from the start instead of adding the new part. So
the total grew with the square of the running time:

$$\text{Total SSD Writes} \approx B \cdot T + \frac{1}{2} R \cdot T^2$$

`B` is the size of the first burst of output, `R` is the steady output per second, and `T` is the time in seconds.

| What was running | Log size | Actually written |
| --- | --- | --- |
| A search that hit a 245 MB line of JSON, for 46.6 hours | 1.71 GB | **~210 TB** |
| A Blender Cycles render or GPU training at 20 KB/s, for 1 hour | 72 MB | **~130 GB** |
| A dev server printing 1 line a second after a 5 MB start, for 10 hours | 5 MB | **~180 GB** |
| The first job with its output sent to a file | ~0 KB | **~0 B** from `LogProgress`, plus the output itself once |

That is 10,000x–70,000x+ more than needed. macOS, Linux and Windows were affected, up to desktop 2.40.0 and `agy`
1.5.30.

**On Windows, a high write count for `Antigravity.exe --type=renderer` is normal.** Windows' `WriteTransferCount`
includes messages between processes as well as disk writes. Look at `language_server.exe` instead, as the scripts
do.

## Run the tests

```bash
python3 tests/test_ssd_guard.py
```

12 groups of tests cover the plugin manifest, the hooks and all three scripts.

## References and credits

- The original report and investigation:
  [Google AI Developers Forum #208954, *Antigravity is about to kill my SSD*](https://discuss.ai.google.dev/t/antigravity-is-about-to-kill-my-ssd/208954)
- The bug report, with measurements from several systems:
  [antigravity-cli#1641](https://github.com/google-antigravity/antigravity-cli/issues/1641)
- Google's release notes: [2.40.1](https://antigravity.google/docs/changelog#rel-hub-2.40.1),
  [2.41.1](https://antigravity.google/docs/changelog#rel-hub-2.41.1)
- [Antigravity plugin documentation](https://antigravity.google/docs/plugins)

This project's own history is in the [changelog](CHANGELOG.md).

## License

[MIT](LICENSE)
