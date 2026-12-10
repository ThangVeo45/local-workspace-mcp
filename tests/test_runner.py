"""Tests for runner.py: strict git hardening, interpreter ban, bwrap argv construction & fail-closed."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from unittest import mock

import pytest

from runner import (
    build_bwrap_argv,
    probe_bwrap,
    run_workspace_command,
    validate_strict_command,
)
from sandbox import SandboxPolicy


def _make_policy(tmp_path: Path, **overrides) -> tuple[Path, SandboxPolicy]:
    ws = tmp_path / "workspace"
    ws.mkdir()
    data = {
        "allowed_dirs": [str(ws)],
        "denied_patterns": [".env", ".env.*", "*.key", ".git"],
        "ignored_dirs": [".git", "node_modules", "graphify-out"],
        "allowed_commands": ["git"],
        "allowed_subcommands": {
            "git": ["status", "diff", "log", "show", "branch", "add", "commit", "checkout", "switch"]
        },
        "isolated_network": False,
        "enabled_tools": ["run_command"],
        "command_timeout_sec": 15,
        "isolated_timeout_sec": 30,
        "max_output_chars": 5000,
        "audit_log_file": str(tmp_path / "mcp_audit.log"),
    }
    data.update(overrides)
    pf = tmp_path / "policy.json"
    pf.write_text(json.dumps(data), encoding="utf-8")
    return ws, SandboxPolicy(pf, data_dir=tmp_path / "data")


def test_strict_git_allowed_injects_hooks_path(tmp_path: Path):
    _, pol = _make_policy(tmp_path)
    try:
        argv = validate_strict_command("git status --short", pol)
        assert Path(argv[0]).name.lower().startswith("git")
        assert argv[1:3] == ["-c", f"core.hooksPath={os.devnull}"]
        assert argv[3:] == ["status", "--short"]

        # Commit messages containing '/' or '..' must NOT be falsely rejected as path escapes
        argv_commit = validate_strict_command('git commit -m "Fix /api/login and ../parent docs"', pol)
        assert argv_commit[3] == "commit"

        # Matching outer quotes stripped cleanly without corrupting inner quotes on Windows
        argv_quotes = validate_strict_command('''git commit -m "Say 'hi'"''', pol)
        assert argv_quotes[-1] == "Say 'hi'"
    finally:
        pol.close()


@pytest.mark.parametrize(
    "bad_cmd",
    [
        "git -C /etc status",
        "git -C/etc status",
        "git -c core.fsmonitor=evil status",
        "git -ccore.pager=evil log",
        "git --git-dir=/tmp/.git status",
        "git --work-tree=/tmp status",
        "git --exec-path=/tmp status",
        "git diff --no-index a b",
        "git log --output=out.txt",
        "git log -oout.txt",
        "git diff --ext-diff",
        "git push origin main",
        "git reset --hard",
        "git clean -fd",
        "git config user.name hacker",
        "git archive HEAD",
        "git worktree add ../escape",
        "git status ../outside",
        "git show /etc/passwd",
        "git show C:/Windows/win.ini",
        "git --no-pager push",
        "git commit -F /etc/passwd",
        "git commit -F/etc/passwd",
        "git commit --file=../secret.txt",
        "git commit -t /etc/passwd",
        "git commit -t/etc/passwd",
        "git commit --template=/etc/passwd",
    ],
)
def test_strict_git_blocks_flag_and_subcommand_escapes(tmp_path: Path, bad_cmd: str):
    _, pol = _make_policy(tmp_path)
    try:
        with pytest.raises(PermissionError):
            validate_strict_command(bad_cmd, pol)
    finally:
        pol.close()


@pytest.mark.parametrize(
    "cmd",
    [
        "python -c 'print(1)'",
        "python3 -c 'print(1)'",
        "node -e '1+1'",
        "bash -c id",
        "cmd /c dir",
        "powershell -c whoami",
        "npm run test",
        "npx cowsay hi",
        "pytest",
        "cat .env",
        "find . -exec sh ;",
        "dir",
    ],
)
def test_strict_blocks_interpreters_and_unlisted_commands_even_if_configured(tmp_path: Path, cmd: str):
    # Even if someone accidentally put python/bash in allowed_commands, hardcoded rail blocks them!
    _, pol = _make_policy(
        tmp_path,
        allowed_commands=["git", "python", "python3", "node", "bash", "cmd", "powershell", "npm", "npx", "pytest"],
    )
    try:
        with pytest.raises(PermissionError):
            validate_strict_command(cmd, pol)
    finally:
        pol.close()


def test_bwrap_argv_masks_secrets_and_respects_network_toggle(tmp_path: Path):
    ws, pol = _make_policy(tmp_path, isolated_network=False)
    try:
        (ws / ".env").write_text("DB_PASS=secret", encoding="utf-8")
        (ws / "tls.key").write_text("private", encoding="utf-8")
        (ws / ".git" / "hooks").mkdir(parents=True)
        (ws / ".git" / "config").write_text("[remote]", encoding="utf-8")
        (ws / ".git" / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
        (ws / ".git" / "index").write_bytes(b"DIRC")
        (ws / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh\nid\n", encoding="utf-8")
        (ws / "graphify-out").mkdir()
        (ws / "app.py").write_text("print('ok')", encoding="utf-8")

        fake_fs = {"/bin", "/lib", "/lib64", "/etc/resolv.conf", "/etc/ssl"}
        argv = build_bwrap_argv(
            ["pytest", "-q"],
            workspace_root=ws,
            cwd=ws,
            policy=pol,
            existing_paths=fake_fs,
        )
        assert "--unshare-all" in argv
        assert "--clearenv" in argv
        assert "--die-with-parent" in argv
        assert "--share-net" not in argv  # default isolated_network=False!

        # Verify denied files inside workspace are masked with /dev/null,
        # .git/hooks is masked with --tmpfs, while .git/HEAD & .git/index stay intact so git works!
        joined = " ".join(argv)
        assert f"--ro-bind /dev/null {(ws / '.env').as_posix()}" in joined
        assert f"--ro-bind /dev/null {(ws / 'tls.key').as_posix()}" in joined
        assert f"--ro-bind /dev/null {(ws / '.git' / 'config').as_posix()}" in joined
        assert f"--tmpfs {(ws / '.git' / 'hooks').as_posix()}" in joined
        assert (ws / ".git" / "HEAD").as_posix() not in joined
        assert (ws / ".git" / "index").as_posix() not in joined
        assert f"--tmpfs {(ws / 'graphify-out').as_posix()}" in joined
        # Server directory is NOT mounted
        assert str(tmp_path / "policy.json") not in joined

        # Now toggle isolated_network=True via hot-reload
        pf = tmp_path / "policy.json"
        cfg = json.loads(pf.read_text(encoding="utf-8"))
        cfg["isolated_network"] = True
        pf.write_text(json.dumps(cfg), encoding="utf-8")
        os.utime(pf, (os.path.getmtime(pf) + 3, os.path.getmtime(pf) + 3))

        argv_net = build_bwrap_argv(
            ["pip", "install", "foo"],
            workspace_root=ws,
            cwd=ws,
            policy=pol,
            existing_paths=fake_fs,
        )
        assert "--share-net" in argv_net
    finally:
        pol.close()


def test_isolated_mode_fails_closed_when_bwrap_unavailable(tmp_path: Path):
    ws, pol = _make_policy(tmp_path)
    try:
        with mock.patch("runner.probe_bwrap", return_value=(False, "bwrap missing")):
            with pytest.raises(RuntimeError, match="fail-closed"):
                run_workspace_command("python3 -c 'print(1)'", ws, pol, exec_mode="isolated")
    finally:
        pol.close()


def test_probe_bwrap_mounts_lib_and_lib64_for_dynamic_linker():
    captured_argv: list[str] = []

    def fake_run(argv, **kwargs):
        captured_argv.extend(argv)
        return mock.Mock(returncode=0, stdout="", stderr="")

    with (
        mock.patch.object(sys, "platform", "linux"),
        mock.patch("shutil.which", return_value="/usr/bin/bwrap"),
        mock.patch("os.path.exists", side_effect=lambda p: p in {"/bin", "/lib", "/lib64"}),
        mock.patch("os.path.islink", return_value=True),
        mock.patch("os.readlink", side_effect=lambda p: f"usr/{p.lstrip('/')}"),
        mock.patch("subprocess.run", side_effect=fake_run),
    ):
        ok, detail = probe_bwrap()
        assert ok is True
        assert detail == "/usr/bin/bwrap"
        joined = " ".join(captured_argv)
        assert "--symlink usr/bin /bin" in joined
        assert "--symlink usr/lib /lib" in joined
        assert "--symlink usr/lib64 /lib64" in joined


@pytest.mark.skipif(not sys.platform.startswith("linux") or not probe_bwrap()[0], reason="Requires Linux with working bubblewrap")
def test_isolated_bwrap_live_sandbox_on_linux(tmp_path: Path):
    ws, pol = _make_policy(tmp_path, isolated_network=False)
    try:
        (tmp_path / ".env").write_text("MCP_SECRET_KEY=host-secret", encoding="utf-8")
        (ws / ".env").write_text("PROJ_SECRET=should-be-masked", encoding="utf-8")

        out_py = run_workspace_command("python3 -c 'print(2+2)'", ws, pol, exec_mode="isolated")
        assert "Exit code: 0" in out_py
        assert "4" in out_py

        out_mask = run_workspace_command("python3 -c 'print(repr(open(\".env\").read()))'", ws, pol, exec_mode="isolated")
        assert "should-be-masked" not in out_mask

        out_env = run_workspace_command("env", ws, pol, exec_mode="isolated")
        assert "MCP_SECRET_KEY" not in out_env
    finally:
        pol.close()
