#!/usr/bin/env python3
"""Cross-platform unit & integration test suite for antigravity-ssd-guard."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time
from unittest import mock

PLUGIN_ROOT = Path(__file__).resolve().parent.parent
HOOK_SCRIPT = PLUGIN_ROOT / "scripts" / "ssd_guard_hook.py"
SCRIPTS_DIR = PLUGIN_ROOT / "skills" / "ssd-guard" / "scripts"
SAFE_RUN = SCRIPTS_DIR / "ssd_safe_run.py"
AUDIT = SCRIPTS_DIR / "ssd_audit.py"
PATCH_CHECK = SCRIPTS_DIR / "ssd_patch_check.py"

sys.path.insert(0, str(PLUGIN_ROOT / "scripts"))
sys.path.insert(0, str(SCRIPTS_DIR))

import ssd_guard_hook as hook  # noqa: E402
import ssd_audit  # noqa: E402
import ssd_patch_check  # noqa: E402
import ssd_safe_run  # noqa: E402
import ssd_code_audit  # noqa: E402
import ssd_io_bench  # noqa: E402
import ssd_system_scan  # noqa: E402


ALLOWED_PLUGIN_KEYS = {
    "$schema",
    "name",
    "displayName",
    "description",
    "version",
    "disabled",
    "logo",
    "suggestedPrompts",
    "skills",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "extensions",
}


def test_plugin_manifest_and_structure() -> None:
    manifest = json.loads((PLUGIN_ROOT / "plugin.json").read_text(encoding="utf-8"))
    extra = set(manifest.keys()) - ALLOWED_PLUGIN_KEYS
    assert not extra, f"Unknown plugin.json keys rejected by schema: {extra}"
    assert re.match(r"^[a-z0-9]+(-[a-z0-9]+)*$", manifest["name"])
    assert 1 <= len(manifest.get("suggestedPrompts", [])) <= 3
    logo = PLUGIN_ROOT / manifest["logo"]
    assert logo.is_file(), f"Missing logo: {logo}"

    skill_md = (PLUGIN_ROOT / "skills" / "ssd-guard" / "SKILL.md").read_text(encoding="utf-8")
    assert skill_md.startswith("---\n")
    assert "name: ssd-guard" in skill_md
    assert "description:" in skill_md
    assert (PLUGIN_ROOT / "rules" / "AGENTS.md").is_file()
    assert (PLUGIN_ROOT / "hooks.json").is_file()
    print("[PASS] plugin.json schema & bundle structure")


def test_pre_tool_use() -> None:
    cases = [
        ("normal sync cmd", {"CommandLine": "git status", "WaitMsBeforeAsync": 5000}, "allow", ""),
        ("python comparison > inside quotes", {"CommandLine": 'python -c "print(5 > 3)"', "WaitMsBeforeAsync": 5000}, "allow", ""),
        ("non-recursive grep", {"CommandLine": 'grep "foo" README.md', "WaitMsBeforeAsync": 5000}, "allow", ""),
        ("unredirected daemon", {"CommandLine": "npm run dev", "IsDaemon": True, "WaitMsBeforeAsync": 500}, "deny", "IsDaemon"),
        ("daemon stdout-only no stderr", {"CommandLine": "npm run dev > scratch/dev.log", "IsDaemon": True, "WaitMsBeforeAsync": 500}, "deny", "IsDaemon"),
        ("daemon 2>&1 only no file", {"CommandLine": "npm run dev 2>&1", "IsDaemon": True, "WaitMsBeforeAsync": 500}, "deny", "IsDaemon"),
        ("daemon pwsh *>", {"CommandLine": "npm run dev *> scratch/dev.log", "IsDaemon": True, "WaitMsBeforeAsync": 500}, "allow", ""),
        ("daemon bash > 2>&1", {"CommandLine": "npm run dev > scratch/dev.log 2>&1", "IsDaemon": True, "WaitMsBeforeAsync": 500}, "allow", ""),
        ("daemon bash &>", {"CommandLine": "npm run dev &> scratch/dev.log", "IsDaemon": True, "WaitMsBeforeAsync": 500}, "allow", ""),
        ("daemon Start-Process", {"CommandLine": "Start-Process python -ArgumentList 'srv.py'", "IsDaemon": True, "WaitMsBeforeAsync": 500}, "allow", ""),
        ("bg <=1000 unredirected", {"CommandLine": "python train.py", "WaitMsBeforeAsync": 500}, "deny", "WaitMsBeforeAsync"),
        ("bg <=1000 redirected", {"CommandLine": 'python train.py > "scratch/train log.txt" 2>&1', "WaitMsBeforeAsync": 500}, "allow", ""),
        ("bg <=1000 pwsh Out-File + 2>&1", {"CommandLine": "python train.py 2>&1 | Out-File scratch/t.log", "WaitMsBeforeAsync": 500}, "allow", ""),
        ("rg unbounded", {"CommandLine": 'rg "foo" .', "WaitMsBeforeAsync": 10000}, "deny", "rg"),
        ("rg quoted > trick", {"CommandLine": 'rg "foo > bar" .', "WaitMsBeforeAsync": 10000}, "deny", "rg"),
        ("rg with head -n only", {"CommandLine": 'rg "foo" . | head -n 60', "WaitMsBeforeAsync": 10000}, "deny", "245 MB"),
        ("rg with caps", {"CommandLine": 'rg --max-columns 300 --max-columns-preview --max-filesize 2M "foo" .', "WaitMsBeforeAsync": 10000}, "allow", ""),
        ("rg filenames only", {"CommandLine": 'rg -l "foo" .', "WaitMsBeforeAsync": 10000}, "allow", ""),
        ("rg --files", {"CommandLine": "rg --files .", "WaitMsBeforeAsync": 10000}, "allow", ""),
        ("grep -rn unbounded", {"CommandLine": 'grep -rn "foo" . | head -n 60', "WaitMsBeforeAsync": 10000}, "deny", "245 MB"),
        ("grep -r searching .Substring(", {"CommandLine": 'grep -r ".Substring(" .', "WaitMsBeforeAsync": 10000}, "deny", "grep"),
        ("grep -rn byte capped", {"CommandLine": 'grep -rn "foo" . | head -c 65536', "WaitMsBeforeAsync": 10000}, "allow", ""),
        ("grep -rl filenames only", {"CommandLine": 'grep -rl "foo" .', "WaitMsBeforeAsync": 10000}, "allow", ""),
        ("git grep unbounded", {"CommandLine": 'git grep "TODO"', "WaitMsBeforeAsync": 10000}, "deny", "git grep"),
        ("git grep -l", {"CommandLine": 'git grep -l "TODO"', "WaitMsBeforeAsync": 10000}, "allow", ""),
        ("findstr /s unbounded", {"CommandLine": 'findstr /s /i "foo" *', "WaitMsBeforeAsync": 10000}, "deny", "findstr"),
        ("findstr /s /m names only", {"CommandLine": 'findstr /s /m "foo" *', "WaitMsBeforeAsync": 10000}, "allow", ""),
        ("pwsh Select-String -Recurse + First only", {"CommandLine": 'Get-ChildItem -Recurse | Select-String "foo" | Select-Object -First 20', "WaitMsBeforeAsync": 10000}, "deny", "245 MB"),
        ("pwsh Select-String -Recurse + Substring", {"CommandLine": 'Get-ChildItem -Recurse | Select-String "foo" | ForEach-Object { "$($_.Path): $($_.Line.Substring(0, [Math]::Min(200, $_.Line.Length)))" }', "WaitMsBeforeAsync": 10000}, "allow", ""),
        ("pwsh Select-String -Recurse + Path only", {"CommandLine": 'Get-ChildItem -Recurse | Select-String "foo" | Select-Object Path, LineNumber', "WaitMsBeforeAsync": 10000}, "allow", ""),
        ("escape hatch comment", {"CommandLine": "python trick.py # ssd-guard-ok", "WaitMsBeforeAsync": 500}, "allow", ""),
        ("ssd_safe_run exempt", {"CommandLine": f'python "{SAFE_RUN}" --log scratch/a.log -- python train.py', "WaitMsBeforeAsync": 500}, "allow", ""),
    ]

    for desc, args, expected, substr in cases:
        payload = {
            "hookEventName": "PreToolUse",
            "toolCall": {"id": "t1", "name": "run_command", "args": args},
        }
        out = hook.handle_pre_tool_use(payload)
        assert out.get("decision") == expected, f"FAIL [{desc}]: expected {expected}, got {out}"
        if substr:
            assert substr in out.get("reason", ""), f"FAIL [{desc}]: expected {substr!r} in {out}"
    print(f"[PASS] PreToolUse unit tests ({len(cases)} cases)")


def test_pre_invocation_watchdog() -> None:
    with tempfile.TemporaryDirectory() as td:
        art = Path(td)
        tdir = art / ".system_generated" / "tasks"
        tdir.mkdir(parents=True)
        state = art / "scratch" / ".ssd_guard_state.json"

        # 1. Clean dir -> {} and zero disk writes
        assert hook.handle_pre_invocation({"artifactDirectoryPath": str(art)}) == {}
        assert not state.exists()

        # 2. Small active log (100 KB) -> still {} and zero disk writes
        (tdir / "task-1.log").write_bytes(b"a" * (100 * 1024))
        assert hook.handle_pre_invocation({"artifactDirectoryPath": str(art)}) == {}
        assert not state.exists()

        # 3. Bloated active log (3 MB) -> alerts ONCE (2MB bucket)
        big = tdir / "task-2.log"
        big.write_bytes(b"x" * (3 * 1024 * 1024))
        out3 = hook.handle_pre_invocation({"artifactDirectoryPath": str(art)})
        assert "injectSteps" in out3
        msg = out3["injectSteps"][0]["systemMessage"]["systemMessage"]
        assert "task-2.log" in msg and "3.00 MB" in msg
        assert state.exists()

        # 4. Same bucket (3.5 MB) -> debounced ({})
        big.write_bytes(b"x" * int(3.5 * 1024 * 1024))
        assert hook.handle_pre_invocation({"artifactDirectoryPath": str(art)}) == {}

        # 5. Next bucket (6 MB) -> escalates ONCE (5MB bucket)
        big.write_bytes(b"x" * (6 * 1024 * 1024))
        assert "injectSteps" in hook.handle_pre_invocation({"artifactDirectoryPath": str(art)})

        # 6. Stale log (10 min old) -> ignored ({})
        old_ts = time.time() - 600
        os.utime(big, (old_ts, old_ts))
        assert hook.handle_pre_invocation({"artifactDirectoryPath": str(art)}) == {}

    print("[PASS] PreInvocation watchdog & zero-write fast-path tests")


def test_hooks_json_shell_execution() -> None:
    """Execute the exact commands declared in hooks.json via native OS shell."""
    cfg = json.loads((PLUGIN_ROOT / "hooks.json").read_text(encoding="utf-8"))
    spec = cfg["ssd-write-amplification-guard"]
    shell_prefix = ["cmd", "/c"] if platform.system() == "Windows" else ["sh", "-c"]

    # PreToolUse deny test
    pre_cmd = spec["PreToolUse"][0]["hooks"][0]["command"]
    res = subprocess.run(
        shell_prefix + [pre_cmd],
        cwd=str(PLUGIN_ROOT),
        input=json.dumps(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "name": "run_command",
                    "args": {"CommandLine": "rg pattern .", "WaitMsBeforeAsync": 10000},
                },
            }
        ),
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    out = json.loads(res.stdout)
    assert out["decision"] == "deny", f"Unexpected hooks.json output: {out}"

    # PreInvocation clean test
    inv_cmd = spec["PreInvocation"][0]["command"]
    res2 = subprocess.run(
        shell_prefix + [inv_cmd],
        cwd=str(PLUGIN_ROOT),
        input=json.dumps({"hookEventName": "PreInvocation"}),
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    assert json.loads(res2.stdout) == {}

    # SessionStart test
    sess_cmd = spec["SessionStart"][0]["command"]
    res3 = subprocess.run(
        shell_prefix + [sess_cmd],
        cwd=str(PLUGIN_ROOT),
        input=json.dumps({"hookEventName": "SessionStart"}),
        capture_output=True,
        text=True,
        timeout=10,
        check=True,
    )
    assert isinstance(json.loads(res3.stdout), dict)
    print(f"[PASS] hooks.json native shell execution ({platform.system()})")


def test_safe_run() -> None:
    with tempfile.TemporaryDirectory() as td:
        log_file = Path(td) / "job.log"
        child = (
            "import sys; "
            "print('LONG:' + 'A'*200000); "
            "[print(f'line-{i}') for i in range(500)]; "
            "sys.stdout.flush(); "
            "print('err-msg', file=sys.stderr)"
        )
        res = subprocess.run(
            [sys.executable, str(SAFE_RUN), "--log", str(log_file), "--", sys.executable, "-c", child],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        assert len(res.stdout) < 5000
        assert "exit=0" in res.stdout and "err-msg" in res.stdout
        assert log_file.stat().st_size > 200_000

        monster = (
            "import sys; "
            "sys.stdout.write('JSON:' + 'Z'*(5*1024*1024) + '\\n'); "
            "sys.stdout.flush(); "
            "i = 0\n"
            "while True:\n"
            "    sys.stdout.write(f'hit-{i}\\n')\n"
            "    i += 1\n"
        )
        res2 = subprocess.run(
            [
                sys.executable,
                str(SAFE_RUN),
                "--cap-bytes",
                "2048",
                "--max-line-chars",
                "80",
                "--",
                sys.executable,
                "-c",
                monster,
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        assert len(res2.stdout.encode("utf-8")) <= 2400
        assert "...[line truncated]" in res2.stdout
        assert "Output capped at 2048 bytes" in res2.stdout
    print("[PASS] ssd_safe_run.py log mode + 5MB single-line byte-cap tests")


def test_audit_and_safe_cleanup() -> None:
    with tempfile.TemporaryDirectory() as td:
        brain = Path(td) / "brain"
        conv = brain / "11111111-2222-3333-4444-555555555555"
        tdir = conv / ".system_generated" / "tasks"
        tdir.mkdir(parents=True)

        # Protected files that MUST NEVER be touched
        protected = [
            brain.parent / "state.vscdb",
            conv / ".system_generated" / "logs" / "transcript.jsonl",
            tdir / "conversations.db",
            tdir / "notes.log",
        ]
        for p in protected:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"P" * (2 * 1024 * 1024))
            old = time.time() - 72 * 3600
            os.utime(p, (old, old))

        # Fresh oversized task log (must NOT be deleted)
        fresh = tdir / "task-10.log"
        fresh.write_bytes(b"F" * (2 * 1024 * 1024))

        # Stale oversized task log (SHOULD be deleted only when --apply)
        stale = tdir / "task-9.log"
        stale.write_bytes(b"S" * (2 * 1024 * 1024))
        old = time.time() - 48 * 3600
        os.utime(stale, (old, old))

        logs = ssd_audit.scan_task_logs([brain])
        assert len(logs) == 2

        dry = ssd_audit.run_clean_stale(logs, min_mb=1.0, older_than_hours=24.0, apply=False)
        assert dry["candidate_count"] == 1
        assert stale.exists()

        applied = ssd_audit.run_clean_stale(logs, min_mb=1.0, older_than_hours=24.0, apply=True)
        assert applied["removed_count"] == 1
        assert not stale.exists()
        assert fresh.exists()
        for p in protected:
            assert p.exists(), f"Protected file was touched: {p}"
    print("[PASS] ssd_audit.py scanning & protected-file cleanup invariants")


def test_patch_check_classifier() -> None:
    ls = [{"pid": 1, "version": "2.40.0"}]
    unpatched = ssd_patch_check.classify_watch(
        {
            "watch_seconds": 5.0,
            "grown_logs": [{"after_bytes": 1_048_576, "delta_bytes": 10}],
            "total_log_growth_bytes": 10,
            "total_ls_write_delta_bytes": 4_200_000,
            "amplification_ratio": 420_000.0,
        },
        ls,
        min_active_log_bytes=512 * 1024,
    )
    assert unpatched["verdict"] == "UNPATCHED"

    patched = ssd_patch_check.classify_watch(
        {
            "watch_seconds": 5.0,
            "grown_logs": [{"after_bytes": 1_048_576, "delta_bytes": 10}],
            "total_log_growth_bytes": 10,
            "total_ls_write_delta_bytes": 4_096,
            "amplification_ratio": 409.6,
        },
        ls,
        min_active_log_bytes=512 * 1024,
    )
    assert patched["verdict"] == "PATCHED"

    idle = ssd_patch_check.classify_watch(
        {
            "watch_seconds": 5.0,
            "grown_logs": [],
            "total_log_growth_bytes": 0,
            "total_ls_write_delta_bytes": 0,
            "amplification_ratio": None,
        },
        ls,
        min_active_log_bytes=512 * 1024,
    )
    assert idle["verdict"] == "NO_ACTIVE_TASK"
    print("[PASS] ssd_patch_check.py verdict classifier tests")


def test_quote_masking_and_redos() -> None:
    assert hook._mask_quoted_strings(r'rg "foo" "C:\repo\" > out.log') == 'rg "" "" > out.log'
    assert hook._mask_quoted_strings(r'cd "C:\repo\" && rg "foo" .') == 'cd "" && rg "" .'
    assert hook._mask_quoted_strings(r'cd "C:\" && npm run dev') == 'cd "" && npm run dev'
    assert hook._mask_quoted_strings(r'cd "\\server\share\" && npm run dev') == 'cd "" && npm run dev'
    assert hook._mask_quoted_strings(r'cd ".\src\" && rg "foo" .') == 'cd "" && rg "" .'
    assert hook._mask_quoted_strings(r'robocopy "C:\src\" "D:\dst\" > out.log') == 'robocopy "" "" > out.log'
    assert hook._mask_quoted_strings(r'python -c "print(\"a > b\")" && rg "foo" .') == 'python -c "" && rg "" .'
    assert hook._mask_quoted_strings(r'rg "foo \" > bar" .') == 'rg "" .'
    assert hook._mask_quoted_strings(r'rg "foo\bar\" > baz" .') == 'rg "" .'

    # PreToolUse with trailing-backslash Windows paths
    res_bypass = hook.handle_pre_tool_use(
        {
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "run_command",
                "args": {"CommandLine": r'echo "C:\repo\" && rg "foo" .', "WaitMsBeforeAsync": 10000},
            },
        }
    )
    assert res_bypass["decision"] == "deny"

    res_redir = hook.handle_pre_tool_use(
        {
            "hookEventName": "PreToolUse",
            "toolCall": {
                "name": "run_command",
                "args": {"CommandLine": r'rg "foo" "C:\repo\" > scratch/out.log', "WaitMsBeforeAsync": 10000},
            },
        }
    )
    assert res_redir["decision"] == "allow"

    # ReDoS resistance on GIT_GREP_CMD_RE
    t0 = time.perf_counter()
    assert hook.GIT_GREP_CMD_RE.match("git " + "-x " * 2000 + "status") is None
    assert hook.GIT_GREP_CMD_RE.match("git " + "-C repo " * 2000 + "status") is None
    assert (time.perf_counter() - t0) < 0.25
    assert hook.GIT_GREP_CMD_RE.match('git -C /repo -c color.ui=never grep "TODO"') is not None
    print("[PASS] Windows trailing-backslash quote masking & GIT_GREP_CMD_RE ReDoS tests")


def test_pre_tool_use_bypasses_and_redirection() -> None:
    # Direct helper checks
    assert hook.has_stdout_sink("echo ok > out.log && rg foo .") is False
    assert hook.has_stdout_sink("rg foo . ; echo ok > out.log") is False
    assert hook.has_stdout_sink("echo ok > out.log && rg foo . > rg.log") is True

    assert hook.has_full_output_redirection("npm run dev 2>&1 > out.log") is False
    assert hook.has_full_output_redirection("npm run dev > out.log 2>&1") is True
    assert hook.has_full_output_redirection("npm run dev 2> err.log > out.log") is True
    assert hook.has_full_output_redirection("echo ok > out.log 2>&1 && npm run dev") is False
    assert hook.has_full_output_redirection("npm run dev && echo ok > out.log 2>&1") is False
    assert hook.has_full_output_redirection("npm run build > b.log 2>&1 && npm run dev > d.log 2>&1") is True
    assert hook.has_full_output_redirection("python train.py 2>&1 | Out-File scratch/t.log") is True
    assert hook.has_full_output_redirection("python train.py | Out-File scratch/t.log") is False

    assert hook.has_full_output_redirection(
        "Start-Process -NoNewWindow -RedirectStandardOutput out.log python srv.py"
    ) is False
    assert hook.has_full_output_redirection(
        "Start-Process -NoNewWindow -RedirectStandardError err.log python srv.py"
    ) is False
    assert hook.has_full_output_redirection(
        "Start-Process -NoNewWindow -RedirectStandardOutput out.log -RedirectStandardError err.log python srv.py"
    ) is True

    cases = [
        # Exempt bypass attempts
        ("echo ssd_audit.py && npm run dev", {"CommandLine": "echo ssd_audit.py && npm run dev", "IsDaemon": True}, "deny"),
        ("echo ssd_safe_run.py && rg", {"CommandLine": 'echo ssd_safe_run.py && rg "foo" .', "WaitMsBeforeAsync": 10000}, "deny"),
        ("rg quoted ssd_audit.py", {"CommandLine": 'rg "ssd_audit.py" .', "WaitMsBeforeAsync": 10000}, "deny"),
        ("rg unquoted ssd_patch_check.py", {"CommandLine": "rg ssd_patch_check.py .", "WaitMsBeforeAsync": 10000}, "deny"),
        ("python -c mention && rg", {"CommandLine": 'python -c "print(\'ssd_audit.py\')" && rg "foo" .', "WaitMsBeforeAsync": 10000}, "deny"),
        ("python other.py ssd_audit.py", {"CommandLine": "python other.py ssd_audit.py", "WaitMsBeforeAsync": 500}, "deny"),
        ("audit && daemon", {"CommandLine": "python ssd_audit.py && npm run dev", "IsDaemon": True}, "deny"),
        ("audit && rg", {"CommandLine": 'python ssd_audit.py && rg "foo" .', "WaitMsBeforeAsync": 10000}, "deny"),
        ("rg quoted # ssd-guard-ok", {"CommandLine": 'rg "# ssd-guard-ok" .', "WaitMsBeforeAsync": 10000}, "deny"),
        ("rg quoted SSD_GUARD_BYPASS=1", {"CommandLine": 'rg "SSD_GUARD_BYPASS=1" .', "WaitMsBeforeAsync": 10000}, "deny"),
        ("echo SSD_GUARD_BYPASS=1 && daemon", {"CommandLine": "echo SSD_GUARD_BYPASS=1 && npm run dev", "IsDaemon": True}, "deny"),
        ("valid ssd_audit.py exec", {"CommandLine": 'python3 "C:\\tools\\ssd_audit.py" --watch 4', "WaitMsBeforeAsync": 500}, "allow"),
        ("valid py -3 ssd_patch_check", {"CommandLine": "py -3 skills/ssd-guard/scripts/ssd_patch_check.py --trickle", "WaitMsBeforeAsync": 500}, "allow"),
        ("cd && ssd_safe_run daemon", {"CommandLine": 'cd app && python "skills/ssd-guard/scripts/ssd_safe_run.py" --log out.log -- npm run dev', "IsDaemon": True}, "allow"),
        ("SSD_GUARD_BYPASS=1 prefix", {"CommandLine": "SSD_GUARD_BYPASS=1 npm run dev", "IsDaemon": True}, "allow"),
        # Chained redirect & pipeline segment checks
        ("echo sink && rg", {"CommandLine": 'echo ok > out.log && rg "foo" .', "WaitMsBeforeAsync": 10000}, "deny"),
        ("rg head-n && echo head-c", {"CommandLine": 'rg "foo" . | head -n 5 && echo ok | head -c 10', "WaitMsBeforeAsync": 10000}, "deny"),
        ("echo redir && daemon", {"CommandLine": "echo ok > out.log 2>&1 && npm run dev", "IsDaemon": True}, "deny"),
        ("cd && daemon redirected", {"CommandLine": "cd app && npm run dev > out.log 2>&1", "IsDaemon": True}, "allow"),
        ("subshell partial redir", {"CommandLine": "(echo ok > out.log 2>&1 && npm run dev)", "IsDaemon": True}, "deny"),
        ("subshell outer redir", {"CommandLine": "(cd app && npm run dev) > out.log 2>&1", "IsDaemon": True}, "allow"),
        ("subshell rg", {"CommandLine": '(rg "foo" .)', "WaitMsBeforeAsync": 10000}, "deny"),
        # POSIX 2>&1 > file order
        ("daemon 2>&1 > file", {"CommandLine": "npm run dev 2>&1 > scratch/dev.log", "IsDaemon": True}, "deny"),
        ("bg 2>&1 > file", {"CommandLine": "npm run dev 2>&1 > scratch/dev.log", "WaitMsBeforeAsync": 500}, "deny"),
        ("daemon 2> err > out", {"CommandLine": "npm run dev 2> scratch/err.log > scratch/out.log", "IsDaemon": True}, "allow"),
        # Start-Process -NoNewWindow stderr requirement
        ("saps -NoNewWindow out only", {"CommandLine": "Start-Process -NoNewWindow -RedirectStandardOutput out.log python srv.py", "IsDaemon": True}, "deny"),
        ("saps -NoNewWindow both", {"CommandLine": "Start-Process -NoNewWindow -RedirectStandardOutput out.log -RedirectStandardError err.log python srv.py", "IsDaemon": True}, "allow"),
        # PWSH_LINE_TRUNC_RE masked vs raw
        ("rg quoted ForEach Substring", {"CommandLine": 'rg "| ForEach-Object { $_.Line.Substring(0, 100) }" .', "WaitMsBeforeAsync": 10000}, "deny"),
        ("rg quoted ForEach slice", {"CommandLine": "rg '| ForEach-Object { $_.Line[0..99] }' .", "WaitMsBeforeAsync": 10000}, "deny"),
        ("rg ForEach literal string", {"CommandLine": 'rg "foo" . | ForEach-Object { "literal .Substring(0, 100)" }', "WaitMsBeforeAsync": 10000}, "deny"),
        ("pwsh recurse prior seg only", {"CommandLine": 'Get-ChildItem -Recurse > files.txt; Select-String "foo" bar.txt', "WaitMsBeforeAsync": 10000}, "allow"),
        # PowerShell -r and findstr -s
        ("pwsh Get-ChildItem -r", {"CommandLine": 'Get-ChildItem -r | Select-String "foo"', "WaitMsBeforeAsync": 10000}, "deny"),
        ("pwsh gci -r | sls", {"CommandLine": 'gci -r | sls "foo"', "WaitMsBeforeAsync": 10000}, "deny"),
        ("findstr -s", {"CommandLine": 'findstr -s "foo" *', "WaitMsBeforeAsync": 10000}, "deny"),
        ("findstr -si", {"CommandLine": 'findstr -si "foo" *', "WaitMsBeforeAsync": 10000}, "deny"),
        ("findstr -s -m names only", {"CommandLine": 'findstr -s -m "foo" *', "WaitMsBeforeAsync": 10000}, "allow"),
        ("git -C grep", {"CommandLine": 'git -C /repo -c color.ui=never grep "TODO"', "WaitMsBeforeAsync": 10000}, "deny"),
    ]
    for desc, args, expected in cases:
        out = hook.handle_pre_tool_use(
            {"hookEventName": "PreToolUse", "toolCall": {"id": "t2", "name": "run_command", "args": args}}
        )
        assert out.get("decision") == expected, f"FAIL [{desc}]: expected {expected}, got {out}"
    print(f"[PASS] Hook bypass, redirect order, Start-Process & flag tests ({len(cases)} cases)")


def test_audit_ctypes_watch_linux_and_validation() -> None:
    # 1. Verify ctypes Win32 handle argtypes / restype configuration
    class _DummyFn:
        def __init__(self) -> None:
            self.argtypes = None
            self.restype = None

    class _DummyKernel32:
        def __init__(self) -> None:
            self.OpenProcess = _DummyFn()
            self.GetProcessIoCounters = _DummyFn()
            self.CloseHandle = _DummyFn()

    dummy = _DummyKernel32()
    ssd_audit._configure_kernel32(dummy)
    assert dummy.OpenProcess.argtypes == [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    assert dummy.OpenProcess.restype is wintypes.HANDLE
    assert dummy.GetProcessIoCounters.argtypes == [
        wintypes.HANDLE,
        ctypes.POINTER(ssd_audit.IO_COUNTERS),
    ]
    assert dummy.GetProcessIoCounters.restype is wintypes.BOOL
    assert dummy.CloseHandle.argtypes == [wintypes.HANDLE]
    assert dummy.CloseHandle.restype is wintypes.BOOL

    if platform.system() == "Windows":
        real_k32 = ssd_audit._get_kernel32()
        assert real_k32.OpenProcess.restype is wintypes.HANDLE
        assert real_k32.OpenProcess.argtypes == [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        assert real_k32.GetProcessIoCounters.restype is wintypes.BOOL
        assert real_k32.CloseHandle.restype is wintypes.BOOL
        self_wb = ssd_audit.get_process_write_bytes_fast(os.getpid())
        assert isinstance(self_wb, int) and self_wb >= 0

    # Verify 64-bit HANDLE > 0x7FFFFFFF passes through unmodified without 32-bit sign extension
    seen_handles: list[int] = []
    high_handle = 0x00000123_80000456

    class _MockWinKernel32:
        def OpenProcess(self, access: int, inherit: bool, pid: int) -> int:
            return high_handle

        def GetProcessIoCounters(self, handle: int, ptr: object) -> int:
            seen_handles.append(handle)
            # Populate the ctypes structure behind byref(counters)
            counters_obj = ptr._obj  # type: ignore[attr-defined]
            counters_obj.WriteTransferCount = 123456789
            return 1

        def CloseHandle(self, handle: int) -> int:
            seen_handles.append(handle)
            return 1

    with mock.patch.object(platform, "system", return_value="Windows"), mock.patch.object(
        ssd_audit, "_get_kernel32", return_value=_MockWinKernel32()
    ):
        assert ssd_audit.get_process_write_bytes_fast(4242) == 123456789
        assert seen_handles == [high_handle, high_handle]

    # 2. Verify run_watch() reports exact 10 B delta on a pre-existing 50 MB stale log
    with tempfile.TemporaryDirectory() as td:
        brain = Path(td) / "brain"
        tdir = brain / "conv-1" / ".system_generated" / "tasks"
        tdir.mkdir(parents=True)

        big_log = tdir / "task-1.log"
        with open(big_log, "wb") as f:
            f.truncate(50 * 1024 * 1024)
        old_ts = time.time() - 3600.0
        os.utime(big_log, (old_ts, old_ts))

        idle_log = tdir / "task-2.log"
        with open(idle_log, "wb") as f:
            f.truncate(10 * 1024 * 1024)
        borderline_ts = time.time() - 122.0
        os.utime(idle_log, (borderline_ts, borderline_ts))

        def _append_during_sleep(_sec: float) -> None:
            with open(big_log, "ab") as f:
                f.write(b"0123456789")

        with mock.patch.object(ssd_audit.time, "sleep", side_effect=_append_during_sleep):
            watch = ssd_audit.run_watch([brain], [], watch_sec=2.0, active_sec=120.0)

        assert len(watch["grown_logs"]) == 1, f"Unexpected grown_logs: {watch['grown_logs']}"
        assert watch["grown_logs"][0]["before_bytes"] == 50 * 1024 * 1024
        assert watch["grown_logs"][0]["after_bytes"] == 50 * 1024 * 1024 + 10
        assert watch["grown_logs"][0]["delta_bytes"] == 10
        assert watch["total_log_growth_bytes"] == 10

    # 3. Verify tightened language_server matching & Linux wchar + write_bytes diagnostics
    assert ssd_audit._is_antigravity_language_server(
        "language_server.exe",
        r"C:\Users\u\AppData\Local\Programs\Antigravity\language_server.exe --override_ide_name antigravity --override_ide_version 2.42.0",
    )
    assert ssd_audit._is_antigravity_language_server(
        "/opt/antigravity/language_server_linux_x64",
        "/opt/antigravity/language_server_linux_x64 --override_ide_version 1.5.30",
    )
    assert not ssd_audit._is_antigravity_language_server("vim", "vim /tmp/language_server.py")
    assert not ssd_audit._is_antigravity_language_server("rg", "rg language_server /opt/antigravity")
    assert not ssd_audit._is_antigravity_language_server("code", "/usr/share/code/code --language_server")
    assert not ssd_audit._is_antigravity_language_server(
        "language_server_linux_x64",
        "/opt/windsurf/language_server_linux_x64 --override_ide_name windsurf --override_ide_version 1.9.0",
    )

    with tempfile.TemporaryDirectory() as td:
        proc_root = Path(td)
        p100 = proc_root / "100"
        p100.mkdir()
        (p100 / "cmdline").write_bytes(
            b"/opt/antigravity/language_server_linux_x64\x00--override_ide_version\x001.5.30\x00"
        )
        (p100 / "io").write_text(
            "rchar: 100\nwchar: 5000000\nsyscr: 5\nsyscw: 20\nread_bytes: 0\nwrite_bytes: 4096\n",
            encoding="utf-8",
        )
        p101 = proc_root / "101"
        p101.mkdir()
        (p101 / "cmdline").write_bytes(b"/usr/bin/nvim\x00--headless\x00language_server.lua\x00")
        (p101 / "io").write_text("wchar: 9999999\nwrite_bytes: 9999999\n", encoding="utf-8")
        p102 = proc_root / "102"
        p102.mkdir()
        (p102 / "cmdline").write_bytes(
            b"/opt/windsurf/language_server_linux_x64\x00--app_data_dir\x00windsurf\x00--override_ide_version\x001.0\x00"
        )
        (p102 / "io").write_text("wchar: 8888\nwrite_bytes: 8888\n", encoding="utf-8")

        found = ssd_audit._discover_linux_language_servers(proc_root=proc_root)
        assert len(found) == 1
        assert found[0]["pid"] == 100
        assert found[0]["version"] == "1.5.30"
        assert found[0]["write_bytes"] == 4096
        assert found[0]["wchar"] == 5000000
        assert found[0]["write_ops"] == 20

    # 3b. Verify scan_task_logs passes follow_symlinks=False on DirEntry
    with tempfile.TemporaryDirectory() as td:
        brain = Path(td) / "brain"
        tdir = brain / "conv-sym" / ".system_generated" / "tasks"
        tdir.mkdir(parents=True)
        real_log = tdir / "task-1.log"
        real_log.write_bytes(b"ok")

        seen_follow_flags: list[tuple[str, bool]] = []
        orig_scandir = os.scandir

        class _EntryProxy:
            def __init__(self, inner: os.DirEntry[str]) -> None:
                self._inner = inner
                self.name = inner.name
                self.path = inner.path

            def is_dir(self, *, follow_symlinks: bool = True) -> bool:
                seen_follow_flags.append(("is_dir", follow_symlinks))
                return self._inner.is_dir(follow_symlinks=follow_symlinks)

            def is_file(self, *, follow_symlinks: bool = True) -> bool:
                seen_follow_flags.append(("is_file", follow_symlinks))
                return self._inner.is_file(follow_symlinks=follow_symlinks)

            def stat(self, *, follow_symlinks: bool = True) -> os.stat_result:
                seen_follow_flags.append(("stat", follow_symlinks))
                return self._inner.stat(follow_symlinks=follow_symlinks)

        class _ScanCtx:
            def __init__(self, p: os.PathLike[str] | str) -> None:
                self._ctx = orig_scandir(p)

            def __enter__(self) -> list[_EntryProxy]:
                return [_EntryProxy(e) for e in self._ctx.__enter__()]

            def __exit__(self, *args: object) -> bool | None:
                return self._ctx.__exit__(*args)

        with mock.patch.object(ssd_audit.os, "scandir", side_effect=_ScanCtx):
            scanned = ssd_audit.scan_task_logs([brain])
        assert len(scanned) == 1
        assert seen_follow_flags and all(flag is False for _, flag in seen_follow_flags)

    # 4. Verify --older-than-hours > 0 validation before --clean-stale --apply
    try:
        ssd_audit.run_clean_stale([], min_mb=1.0, older_than_hours=0.0, apply=True)
        raise AssertionError("Expected ValueError for older_than_hours=0 with apply=True")
    except ValueError:
        pass

    cli_err = subprocess.run(
        [sys.executable, str(AUDIT), "--clean-stale", "--apply", "--older-than-hours", "0"],
        capture_output=True,
        text=True,
        timeout=10,
        check=False,
    )
    assert cli_err.returncode != 0
    assert "older-than-hours" in (cli_err.stderr + cli_err.stdout)
    print("[PASS] ssd_audit.py ctypes signatures, watch delta, Linux proc & validation tests")


def test_safe_run_edge_cases() -> None:
    with tempfile.TemporaryDirectory() as td:
        # 1. Oversized first line in run_capped_stream_mode is preserved/truncated, not dropped
        res = subprocess.run(
            [
                sys.executable,
                str(SAFE_RUN),
                "--cap-bytes",
                "64",
                "--max-line-chars",
                "300",
                "--",
                sys.executable,
                "-c",
                "print('HEAD:' + 'Z' * 5000)",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        assert "HEAD:" in res.stdout
        assert "...[line truncated]" in res.stdout
        assert "Output capped at 64 bytes" in res.stdout

        # 2. True newest trailing bytes in run_log_mode
        log_file = Path(td) / "tail.log"
        res_tail = subprocess.run(
            [
                sys.executable,
                str(SAFE_RUN),
                "--log",
                str(log_file),
                "--tail-lines",
                "25",
                "--tail-bytes",
                "100",
                "--",
                sys.executable,
                "-c",
                "[print(f'row-{i:03d}') for i in range(50)]",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        assert "row-049" in res_tail.stdout
        assert "row-048" in res_tail.stdout
        assert "row-000" not in res_tail.stdout
        assert "row-025" not in res_tail.stdout

        # Single oversized final line still keeps newest trailing marker
        log_file2 = Path(td) / "single_long.log"
        res_single = subprocess.run(
            [
                sys.executable,
                str(SAFE_RUN),
                "--log",
                str(log_file2),
                "--tail-bytes",
                "60",
                "--max-line-chars",
                "200",
                "--",
                sys.executable,
                "-c",
                "print('START_' + 'X' * 150 + '_TAIL_END')",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )
        assert "_TAIL_END" in res_single.stdout

        # 3. Non-zero exit code propagation (uncapped & log mode & capped-after-failure)
        res_fail_log = subprocess.run(
            [
                sys.executable,
                str(SAFE_RUN),
                "--log",
                str(Path(td) / "fail.log"),
                "--",
                sys.executable,
                "-c",
                "import sys; print('bye'); sys.exit(4)",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert res_fail_log.returncode == 4
        assert "exit=4" in res_fail_log.stdout

        res_fail_cap = subprocess.run(
            [
                sys.executable,
                str(SAFE_RUN),
                "--cap-bytes",
                "4096",
                "--",
                sys.executable,
                "-c",
                "import sys; print('short'); sys.exit(3)",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert res_fail_cap.returncode == 3

        # 4. KeyboardInterrupt terminates proc even when uncapped
        fake_proc = mock.MagicMock()
        fake_proc.poll.return_value = None
        fake_proc.stdout = mock.MagicMock()
        fake_proc.stdout.read.side_effect = KeyboardInterrupt
        with mock.patch.object(ssd_safe_run, "_spawn", return_value=fake_proc):
            try:
                ssd_safe_run.run_capped_stream_mode(["echo", "hi"], None, cap_bytes=4096, max_line_chars=80)
                raise AssertionError("Expected KeyboardInterrupt")
            except KeyboardInterrupt:
                pass
        fake_proc.terminate.assert_called_once()
        fake_proc.stdout.close.assert_called_once()
    print("[PASS] ssd_safe_run.py oversized first line, newest tail, exit & Ctrl-C tests")


def test_patch_check_duration_and_probe_isolation() -> None:
    # 1. --trickle --duration 6 must NOT be overridden to 12
    with mock.patch.object(ssd_patch_check, "run_trickle", return_value=0) as m_trickle:
        with mock.patch.object(sys, "argv", ["ssd_patch_check.py", "--trickle", "--duration", "6"]):
            assert ssd_patch_check.main() == 0
        m_trickle.assert_called_once_with(1024, 6)

    with mock.patch.object(ssd_patch_check, "run_trickle", return_value=0) as m_trickle_def:
        with mock.patch.object(sys, "argv", ["ssd_patch_check.py", "--trickle"]):
            assert ssd_patch_check.main() == 0
        m_trickle_def.assert_called_once_with(1024, 12)

    # 2. Isolate trickle probe log path instead of assuming grown[0]
    ls = [{"pid": 1, "version": "2.42.0"}]
    with tempfile.TemporaryDirectory() as td:
        noisy_log = Path(td) / "task-1.log"
        noisy_log.write_bytes(b"webpack compiling...\n" * 500)
        probe_log = Path(td) / "task-2.log"
        probe_log.write_text(
            "[ssd_patch_check] trickle start burst=1024KB duration=12s\n" + ("X" * 1023 + "\n") * 1024,
            encoding="utf-8",
        )

        watch = {
            "watch_seconds": 5.0,
            "grown_logs": [
                {"path": str(noisy_log), "after_bytes": 10_000_000, "delta_bytes": 5_000_000},
                {"path": str(probe_log), "after_bytes": 1_048_576, "delta_bytes": 10},
            ],
            "total_log_growth_bytes": 5_000_010,
            "total_ls_write_delta_bytes": 12_000_000,
            "amplification_ratio": 2.4,
        }
        res_unpatched = ssd_patch_check.classify_watch(
            watch, ls, min_active_log_bytes=512 * 1024
        )
        assert res_unpatched["verdict"] == "UNPATCHED", res_unpatched
        assert res_unpatched.get("probe_log") == str(probe_log)

        # When O_APPEND is patched, 5 MB growth in noisy_log yields ~5 MB ls_delta -> PATCHED
        watch_patched = dict(watch, total_ls_write_delta_bytes=5_004_096, amplification_ratio=1.0)
        res_patched = ssd_patch_check.classify_watch(
            watch_patched, ls, min_active_log_bytes=512 * 1024
        )
        assert res_patched["verdict"] == "PATCHED", res_patched

        # Explicit probe_log_path overrides marker/order
        res_explicit = ssd_patch_check.classify_watch(
            {
                "watch_seconds": 5.0,
                "grown_logs": [
                    {"path": "/tmp/other.log", "after_bytes": 10_000_000, "delta_bytes": 5_000_000},
                    {"path": "/tmp/my_probe.log", "after_bytes": 1_048_576, "delta_bytes": 10},
                ],
                "total_log_growth_bytes": 5_000_010,
                "total_ls_write_delta_bytes": 12_000_000,
                "amplification_ratio": 2.4,
            },
            ls,
            min_active_log_bytes=512 * 1024,
            probe_log_path="/tmp/my_probe.log",
        )
        assert res_explicit["verdict"] == "UNPATCHED"
        assert res_explicit.get("probe_log") == "/tmp/my_probe.log"
    print("[PASS] ssd_patch_check.py --trickle --duration & probe isolation tests")


def test_code_audit_python_and_multilang() -> None:
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)

        # 1. Bad Python file hitting SSD001..SSD005
        bad_py = root / "bad_service.py"
        bad_py.write_text(
            "\n".join(
                [
                    "import logging, os, sqlite3",
                    "from pathlib import Path",
                    "STATE = Path('state.json')",
                    "logging.FileHandler('app.log')",
                    "def run_daemon(rows, fd):",
                    "    conn = sqlite3.connect('telemetry.db')",
                    "    cur = conn.cursor()",
                    "    for r in rows:",
                    "        STATE.write_text(str(r))",
                    "        cur.execute('INSERT INTO ev VALUES (?)', (r,))",
                    "        conn.commit()",
                    "        os.fsync(fd)",
                    "    while True:",
                    "        cur.execute('VACUUM')",
                    "        break",
                ]
            ),
            encoding="utf-8",
        )
        f_bad = ssd_code_audit.audit_file(bad_py)
        rules_hit = {f["rule"] for f in f_bad}
        assert {"SSD001", "SSD002", "SSD003", "SSD004", "SSD005"}.issubset(rules_hit), (
            f"Expected SSD001-SSD005, got {rules_hit}: {f_bad}"
        )

        # 2. Good Python file: distinct loop files (incl. 1-hop derived var & NamedTemporaryFile), append mode, WAL + batched executemany
        good_py = root / "good_service.py"
        good_py.write_text(
            "\n".join(
                [
                    "import logging, sqlite3, tempfile",
                    "from logging.handlers import RotatingFileHandler",
                    "from pathlib import Path",
                    "RotatingFileHandler('app.log', maxBytes=1024*1024, backupCount=3)",
                    "def run_clean(files, rows, out_dir):",
                    "    for p in files:",
                    "        p.write_text('once')",
                    "        derived = out_dir / f'{p}.json'",
                    "        derived.write_text('once')",
                    "        with tempfile.NamedTemporaryFile(mode='w') as tf:",
                    "            tf.write('tmp')",
                    "    for line in rows:",
                    "        with open('events.jsonl', 'a') as fp:",
                    "            fp.write(str(line))",
                    "    conn = sqlite3.connect('telemetry.db')",
                    "    conn.execute('PRAGMA journal_mode=WAL')",
                    "    conn.executemany('INSERT INTO ev VALUES (?)', [(r,) for r in rows])",
                    "    conn.commit()",
                    "    mem = sqlite3.connect(':memory:')",
                    "    mem.execute('INSERT INTO t VALUES (1)')",
                ]
            ),
            encoding="utf-8",
        )
        f_good = ssd_code_audit.audit_file(good_py)
        assert not f_good, f"Expected 0 findings on clean code, got {f_good}"

        # 2b. Custom virtualenv directory (pyvenv.cfg) is skipped automatically
        custom_venv = root / ".custom-env"
        custom_venv.mkdir()
        (custom_venv / "pyvenv.cfg").write_text("home = /usr/bin\n", encoding="utf-8")
        (custom_venv / "third_party.py").write_text(
            "from pathlib import Path\nP = Path('x')\nwhile True:\n    P.write_text('a')\n",
            encoding="utf-8",
        )
        collected = ssd_code_audit.collect_source_files([root], include_tests=False)
        assert all(".custom-env" not in str(p) for p in collected), collected

        # 3. Inline suppression (# ssd-guard-ignore: SSD001)
        sup_py = root / "suppressed.py"
        sup_py.write_text(
            "from pathlib import Path\n"
            "P = Path('x.txt')\n"
            "for i in range(3):\n"
            "    P.write_text(str(i))  # ssd-guard-ignore: SSD001\n",
            encoding="utf-8",
        )
        assert not ssd_code_audit.audit_file(sup_py)

        # 4. Autocommit + `with conn:` inside loop
        auto_py = root / "autocommit.py"
        auto_py.write_text(
            "import sqlite3\n"
            "conn = sqlite3.connect('a.db', isolation_level=None)\n"
            "conn.execute('PRAGMA journal_mode=WAL')\n"
            "for x in [1, 2]:\n"
            "    conn.execute('INSERT INTO t VALUES (?)', (x,))\n"
            "    with conn:\n"
            "        pass\n",
            encoding="utf-8",
        )
        f_auto = ssd_code_audit.audit_file(auto_py)
        assert sum(1 for f in f_auto if f["rule"] == "SSD002") >= 2, f_auto

        # 5. JS / Go / Rust structural checks
        bad_ts = root / "worker.ts"
        bad_ts.write_text(
            "const db = new Database('metrics.db');\n"
            "setInterval(() => {\n"
            "  fs.writeFileSync('state.json', '{}');\n"
            "  db.prepare('INSERT INTO m VALUES (1)').run();\n"
            "  fs.fsyncSync(1);\n"
            "}, 1000);\n",
            encoding="utf-8",
        )
        ts_rules = {f["rule"] for f in ssd_code_audit.audit_file(bad_ts)}
        assert {"SSD001", "SSD002", "SSD003", "SSD004"}.issubset(ts_rules), ts_rules

        bad_go = root / "daemon.go"
        bad_go.write_text(
            "package main\nfunc loop(f *os.File) {\n  for i := 0; i < 10; i++ {\n"
            "    os.WriteFile(\"s.json\", nil, 0644)\n    f.Sync()\n  }\n}\n",
            encoding="utf-8",
        )
        go_rules = {f["rule"] for f in ssd_code_audit.audit_file(bad_go)}
        assert {"SSD001", "SSD004"}.issubset(go_rules), go_rules

        bad_rs = root / "daemon.rs"
        bad_rs.write_text(
            "fn run(f: &std::fs::File) {\n  loop {\n    std::fs::write(\"s.json\", \"x\").unwrap();\n"
            "    f.sync_all().unwrap();\n  }\n}\n",
            encoding="utf-8",
        )
        rs_rules = {f["rule"] for f in ssd_code_audit.audit_file(bad_rs)}
        assert {"SSD001", "SSD004"}.issubset(rs_rules), rs_rules

    # 6. Dogfood: this repo itself must have 0 HIGH findings
    own_files = ssd_code_audit.collect_source_files([PLUGIN_ROOT], include_tests=False)
    own_high = [
        f
        for fp in own_files
        for f in ssd_code_audit.audit_file(fp)
        if f["severity"] == "high"
    ]
    assert not own_high, f"Dogfood code audit found HIGH issues in repo: {own_high}"
    print("[PASS] ssd_code_audit.py Python AST, multi-lang, suppression & dogfood tests")


def test_io_bench_profiler_and_gates() -> None:
    # 1. Pure budget evaluation tests
    sample = {
        "projected_gb_per_day": 12.5,
        "write_mb": 4.2,
        "amplification_ratio": 85.0,
        "small_block_thrash_detected": True,
        "write_ops": 500,
        "avg_kb_per_op": 4.0,
        "write_ops_per_sec": 50.0,
    }
    viols = ssd_io_bench.evaluate_budget(
        sample,
        max_gb_per_day=1.0,
        max_write_mb=2.0,
        max_amp=10.0,
        fail_on_small_block=True,
    )
    assert len(viols) == 4, viols
    assert not ssd_io_bench.evaluate_budget(sample, max_gb_per_day=20.0, max_write_mb=10.0, max_amp=100.0)

    # 2. Live child profiling test (in-place file rewrite churn in watch_dir)
    with tempfile.TemporaryDirectory() as td:
        wdir = Path(td)
        target = wdir / "state.bin"
        target.write_bytes(b"A" * 16384)
        churn_code = (
            "import time\n"
            "from pathlib import Path\n"
            f"p = Path({str(target)!r})\n"
            "for i in range(6):\n"
            "    p.write_bytes(b'B' * 16384)\n"
            "    time.sleep(0.18)\n"
        )
        metrics = ssd_io_bench.run_benchmark(
            cmd_argv=[sys.executable, "-c", churn_code],
            watch_dir=wdir,
            poll_interval=0.1,
        )
        assert metrics["exit_code"] == 0
        assert metrics["hot_churn_files"], f"Expected hot churn detection: {metrics}"
        if platform.system() in ("Windows", "Linux"):
            assert (metrics["write_bytes"] or 0) >= 64 * 1024, metrics
            assert metrics["in_place_churn_detected"] is True, metrics

        # 3. CLI exit code 1 when budget violated on live process
        res = subprocess.run(
            [
                sys.executable,
                str(SCRIPTS_DIR / "ssd_io_bench.py"),
                "--watch-dir",
                str(wdir),
                "--max-write-mb",
                "0.01",
                "--json",
                "--",
                sys.executable,
                "-c",
                churn_code,
            ],
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
        )
        parsed = json.loads(res.stdout)
        if platform.system() in ("Windows", "Linux"):
            assert res.returncode == 1, parsed
            assert parsed["verdict"] == "FAIL", parsed
    print("[PASS] ssd_io_bench.py live profiler, churn detection & CI gate tests")


def test_system_scan_offenders_deltas_and_churn() -> None:
    # 1. Semver Antigravity patch classifier
    assert ssd_system_scan.is_antigravity_version_unpatched("2.36.0") is True
    assert ssd_system_scan.is_antigravity_version_unpatched("2.40.0") is True
    assert ssd_system_scan.is_antigravity_version_unpatched("2.40.1") is False
    assert ssd_system_scan.is_antigravity_version_unpatched("2.41.0") is True
    assert ssd_system_scan.is_antigravity_version_unpatched("2.41.1") is False
    assert ssd_system_scan.is_antigravity_version_unpatched("2.43.1") is False
    assert ssd_system_scan.is_antigravity_version_unpatched("1.5.30") is True
    assert ssd_system_scan.is_antigravity_version_unpatched("1.5.31") is False
    assert ssd_system_scan.is_antigravity_version_unpatched("unknown") is None

    # 2. Known-offender checks (mocked Intel CIP + unpatched Antigravity + SearchIndexer)
    fake_procs = {
        101: {"pid": 101, "name": "esrv_svc.exe", "write_bytes": 10**9, "write_ops": 250000},
        202: {"pid": 202, "name": "SearchIndexer.exe", "write_bytes": 100 * 1024**3, "write_ops": 40_000_000},
    }
    fake_ls = [{"pid": 303, "name": "language_server.exe", "version": "2.40.0"}]
    with mock.patch("platform.system", return_value="Windows"), mock.patch(
        "subprocess.run",
        return_value=subprocess.CompletedProcess([], 0, stdout="", stderr=""),
    ):
        alerts = ssd_system_scan.check_known_offenders(fake_procs, ls_procs=fake_ls)
    alert_ids = {a["id"] for a in alerts}
    assert "INTEL_CIP_ESRV" in alert_ids, alerts
    assert "ANTIGRAVITY_UNPATCHED_LOGPROGRESS" in alert_ids, alerts
    assert "WIN_SEARCH_INDEXER_CHURN" in alert_ids, alerts

    # 3. Process delta & small-block thrash vs Windows IPC classification
    s0 = {
        1: {"pid": 1, "name": "esrv_svc.exe", "write_bytes": 1_000_000, "write_ops": 1000},
        2: {"pid": 2, "name": "Antigravity.exe", "write_bytes": 1_000_000, "write_ops": 1000},
    }
    s1 = {
        1: {"pid": 1, "name": "esrv_svc.exe", "write_bytes": 1_000_000 + 2_000_000, "write_ops": 1000 + 500},
        2: {"pid": 2, "name": "Antigravity.exe", "write_bytes": 1_000_000 + 20_000_000, "write_ops": 1000 + 5000},
    }
    rows = ssd_system_scan.compute_process_deltas(s0, s1, elapsed_sec=5.0, system_name="Windows")
    by_name = {r["name"]: r for r in rows}
    assert by_name["esrv_svc.exe"]["small_block_thrash"] is True, by_name
    assert by_name["esrv_svc.exe"]["ipc_included_note"] is False, by_name
    assert by_name["Antigravity.exe"]["ipc_included_note"] is True, by_name
    assert by_name["Antigravity.exe"]["small_block_thrash"] is False, by_name

    # 4. New scripts exempted in PreToolUse command position
    for script_name in ("ssd_code_audit.py", "ssd_io_bench.py", "ssd_system_scan.py"):
        out = hook.handle_pre_tool_use(
            {
                "hookEventName": "PreToolUse",
                "toolCall": {
                    "name": "run_command",
                    "args": {
                        "CommandLine": f"python {SCRIPTS_DIR / script_name} --help",
                        "WaitMsBeforeAsync": 500,
                    },
                },
            }
        )
        assert out["decision"] == "allow", f"{script_name} should be exempted: {out}"

    print("[PASS] ssd_system_scan.py offenders, deltas, IPC filter & hook exemption tests")


def test_here_strings_pipeline_scoping_and_rg_max_columns() -> None:
    cases = [
        (
            "pwsh single-quoted here-string with apostrophe",
            {
                "CommandLine": (
                    "@'\n"
                    "# Check user's logs\n"
                    "msg = 'Select-String'\n"
                    "Get-ChildItem -Recurse | Select-String 'bar'\n"
                    "'@ | py -3.13 -"
                ),
                "WaitMsBeforeAsync": 10000,
            },
            "allow",
        ),
        (
            "pwsh double-quoted here-string",
            {
                "CommandLine": (
                    '@"\n'
                    'x = "hello"\n'
                    'Get-ChildItem -Recurse | Select-String "foo"\n'
                    'rg -n "bar" .\n'
                    '"@ | py -3.13 -'
                ),
                "WaitMsBeforeAsync": 10000,
            },
            "allow",
        ),
        (
            "unrelated recurse in earlier semicolon statement",
            {
                "CommandLine": (
                    '$nm = (Get-ChildItem "$HOME\\.espressif\\tools" -Recurse -Filter "nm.exe" | '
                    "Select-Object -First 1).FullName; "
                    '& $nm $elf | Select-String " [bBdD] "'
                ),
                "WaitMsBeforeAsync": 10000,
            },
            "allow",
        ),
        (
            "unrelated recurse in separate line",
            {
                "CommandLine": (
                    "Get-ChildItem 'src/tools' -Recurse -File -Depth 2 | Select-Object Name\n"
                    'ffmpeg -hide_banner -encoders 2>&1 | Select-String -Pattern "h264_nvenc|aac"'
                ),
                "WaitMsBeforeAsync": 10000,
            },
            "allow",
        ),
        (
            "direct multiline recursive pipe denied",
            {
                "CommandLine": 'Get-ChildItem -Recurse -File |\n  Select-String "pattern"',
                "WaitMsBeforeAsync": 10000,
            },
            "deny",
        ),
        (
            "rg positive --max-columns space",
            {"CommandLine": 'rg -n "pitBox" src/ai.js --max-columns 200', "WaitMsBeforeAsync": 10000},
            "allow",
        ),
        (
            "rg positive --max-columns=",
            {"CommandLine": 'rg -n "pitBox" src --max-columns=300', "WaitMsBeforeAsync": 10000},
            "allow",
        ),
        (
            "rg positive -M",
            {"CommandLine": 'rg -n "pitBox" src -M 300', "WaitMsBeforeAsync": 10000},
            "allow",
        ),
        (
            "rg --max-columns 0 denied",
            {"CommandLine": 'rg --max-columns 0 "pattern" src', "WaitMsBeforeAsync": 10000},
            "deny",
        ),
        (
            "rg --max-columns=0 denied",
            {"CommandLine": 'rg --max-columns=0 "pattern" src', "WaitMsBeforeAsync": 10000},
            "deny",
        ),
        (
            "rg -M 0 denied",
            {"CommandLine": 'rg -M 0 "pattern" src', "WaitMsBeforeAsync": 10000},
            "deny",
        ),
    ]
    for desc, args, expected in cases:
        out = hook.handle_pre_tool_use(
            {"hookEventName": "PreToolUse", "toolCall": {"id": "t2", "name": "run_command", "args": args}}
        )
        assert out.get("decision") == expected, f"FAIL [{desc}]: expected {expected}, got {out}"
    print(f"[PASS] Here-strings, pipeline scoping & rg --max-columns tests ({len(cases)} cases)")


def main() -> int:
    test_plugin_manifest_and_structure()
    test_pre_tool_use()
    test_pre_invocation_watchdog()
    test_hooks_json_shell_execution()
    test_safe_run()
    test_audit_and_safe_cleanup()
    test_patch_check_classifier()
    test_quote_masking_and_redos()
    test_pre_tool_use_bypasses_and_redirection()
    test_here_strings_pipeline_scoping_and_rg_max_columns()
    test_audit_ctypes_watch_linux_and_validation()
    test_safe_run_edge_cases()
    test_patch_check_duration_and_probe_isolation()
    test_code_audit_python_and_multilang()
    test_io_bench_profiler_and_gates()
    test_system_scan_offenders_deltas_and_churn()
    print("\nALL TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
