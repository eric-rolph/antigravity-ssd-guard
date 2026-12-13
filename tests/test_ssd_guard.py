#!/usr/bin/env python3
"""Cross-platform unit & integration test suite for antigravity-ssd-guard."""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import tempfile
import time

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


def main() -> int:
    test_plugin_manifest_and_structure()
    test_pre_tool_use()
    test_pre_invocation_watchdog()
    test_hooks_json_shell_execution()
    test_safe_run()
    test_audit_and_safe_cleanup()
    test_patch_check_classifier()
    print("\nALL TESTS PASSED!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
