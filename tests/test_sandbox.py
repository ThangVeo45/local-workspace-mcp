"""Tests for config.py and sandbox.py (path containment, self-protection, hot-reload, sealed graphify-out)."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest

from config import Settings, validate_redirect_uri
from sandbox import SandboxPolicy


def _write_policy(path: Path, allowed_dirs: list[str], **overrides) -> Path:
    data = {
        "allowed_dirs": allowed_dirs,
        "denied_patterns": [".env", ".env.*", "*.key", "*.pem", ".git"],
        "ignored_dirs": [".git", "node_modules", "graphify-out"],
        "allowed_commands": ["git"],
        "allowed_subcommands": {"git": ["status", "diff", "log"]},
        "enabled_tools": [
            "list_dir",
            "read_file",
            "write_file",
            "edit_file",
            "search_files",
            "grep_text",
            "run_command",
            "workspace_brief",
            "graph_query",
            "graph_path",
            "graph_rebuild",
        ],
        "max_file_bytes": 524288,
        "max_output_chars": 200,
        "audit_log_file": str(path.parent / "mcp_audit.log"),
    }
    data.update(overrides)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return path


def test_settings_validation_defaults_and_guardrails():
    with pytest.raises(RuntimeError, match="at least 16"):
        Settings.from_env({"MCP_SECRET_KEY": "short"}, load_dotenv_file=False)

    with pytest.raises(RuntimeError, match="non-loopback"):
        Settings.from_env(
            {"MCP_SECRET_KEY": "a" * 32, "MCP_HOST": "0.0.0.0"},
            load_dotenv_file=False,
        )

    with pytest.raises(RuntimeError, match="MCP_OAUTH_REDIRECT_URIS"):
        Settings.from_env(
            {"MCP_SECRET_KEY": "a" * 32, "MCP_OAUTH_CLIENT_ID": "cid-1"},
            load_dotenv_file=False,
        )

    cfg = Settings.from_env({"MCP_SECRET_KEY": "a" * 32}, load_dotenv_file=False)
    assert cfg.allow_static_bearer is False
    assert cfg.stateless_http is True
    assert cfg.host == "127.0.0.1"
    assert cfg.oauth_allow_dcr is True


def test_redirect_uri_validation():
    assert validate_redirect_uri("https://oauth-redirect.googleusercontent.com/r/abc").startswith("https://")
    assert validate_redirect_uri("http://localhost:8080/cb").startswith("http://localhost")
    assert validate_redirect_uri("http://127.0.0.1:9000/cb").startswith("http://127.0.0.1")

    for bad in ("http://evil.com/cb", "javascript:alert(1)", "https://ok.com/cb#frag", ""):
        with pytest.raises(ValueError):
            validate_redirect_uri(bad)


def test_relative_paths_resolve_against_primary_workspace(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    readme = ws / "README.md"
    readme.write_text("hello", encoding="utf-8")
    policy_file = _write_policy(tmp_path / "policy.json", [str(ws)])
    pol = SandboxPolicy(policy_file, data_dir=tmp_path / "data")
    try:
        assert pol.validate_path(".") == ws.resolve()
        assert pol.validate_path("README.md") == readme.resolve()
    finally:
        pol.close()


def test_path_traversal_and_outside_access_blocked(tmp_path: Path):
    ws = tmp_path / "workspace"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    secret = outside / "secret.txt"
    secret.write_text("top-secret", encoding="utf-8")

    policy_file = _write_policy(tmp_path / "policy.json", [str(ws)])
    pol = SandboxPolicy(policy_file, data_dir=tmp_path / "data")
    try:
        with pytest.raises(PermissionError):
            pol.validate_path("../outside/secret.txt")
        with pytest.raises(PermissionError):
            pol.validate_path(str(secret))
        with pytest.raises(PermissionError):
            pol.validate_path("bad\x00file.txt", must_exist=False)
    finally:
        pol.close()


def test_forbidden_roots_in_allowed_dirs_rejected(tmp_path: Path):
    root_drive = Path(tmp_path.anchor)
    policy_file = _write_policy(tmp_path / "policy.json", [str(root_drive)])
    with pytest.raises(PermissionError, match="overly broad root"):
        SandboxPolicy(policy_file, data_dir=tmp_path / "data")

    policy_home = _write_policy(tmp_path / "policy_home.json", [str(Path.home())])
    with pytest.raises(PermissionError, match="overly broad root"):
        SandboxPolicy(policy_home, data_dir=tmp_path / "data")


def test_denied_patterns_case_insensitive_and_full_git_blocked(tmp_path: Path):
    ws = tmp_path / "workspace"
    (ws / ".git" / "hooks").mkdir(parents=True)
    (ws / ".ENV").write_text("SECRET=1", encoding="utf-8")
    (ws / ".env.local").write_text("SECRET=2", encoding="utf-8")
    (ws / "MyServer.KEY").write_text("key", encoding="utf-8")
    (ws / ".git" / "config").write_text("[core]", encoding="utf-8")
    (ws / ".git" / "hooks" / "pre-commit").write_text("#!/bin/sh", encoding="utf-8")

    policy_file = _write_policy(tmp_path / "policy.json", [str(ws)])
    pol = SandboxPolicy(policy_file, data_dir=tmp_path / "data")
    try:
        for rel in (".ENV", ".env.local", "MyServer.KEY", ".git/config", ".git/hooks/pre-commit"):
            with pytest.raises(PermissionError):
                pol.validate_path(rel)
        # Writing new git hook must also fail
        with pytest.raises(PermissionError):
            pol.validate_path(".git/hooks/post-checkout", must_exist=False)
    finally:
        pol.close()


def test_self_protection_and_sealed_graphify_out(tmp_path: Path):
    # Even if policy.json, data/oauth.db, and mcp_audit.log sit inside allowed_dirs, block access!
    ws = tmp_path / "workspace"
    ws.mkdir()
    data_dir = ws / "data"
    data_dir.mkdir()
    (data_dir / "oauth.db").write_text("sqlite", encoding="utf-8")
    (ws / "graphify-out").mkdir()
    (ws / "graphify-out" / "graph.json").write_text("{}", encoding="utf-8")

    policy_file = _write_policy(
        ws / "policy.json",
        [str(ws)],
        audit_log_file=str(ws / "mcp_audit.log"),
    )
    pol = SandboxPolicy(policy_file, data_dir=data_dir)
    try:
        pol.audit("test", "hello")
        for protected in (
            "policy.json",
            "data/oauth.db",
            "mcp_audit.log",
            "graphify-out/graph.json",
        ):
            with pytest.raises(PermissionError):
                pol.validate_path(protected)

        # Dedicated knowledge gateway works for graphify-out
        root, gdir = pol.validate_knowledge_dir(".")
        assert root == ws.resolve()
        assert gdir == (ws / "graphify-out").resolve()
    finally:
        pol.close()


def test_hot_reload_policy_and_truncation(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    policy_file = _write_policy(tmp_path / "policy.json", [str(ws)], max_output_chars=25)
    pol = SandboxPolicy(policy_file, data_dir=tmp_path / "data")
    try:
        pol.check_tool("write_file")
        assert "Truncated" in pol.truncate("x" * 100)

        # Ensure mtime changes across filesystem timestamp resolution
        time.sleep(0.05)
        _write_policy(policy_file, [str(ws)], enabled_tools=["read_file"])
        os.utime(policy_file, (time.time() + 2, time.time() + 2))

        with pytest.raises(PermissionError, match="disabled"):
            pol.check_tool("write_file")
        pol.check_tool("read_file")
    finally:
        pol.close()


def test_multisegment_wildcard_denied_patterns(tmp_path: Path):
    ws = tmp_path / "workspace"
    (ws / "config").mkdir(parents=True)
    (ws / "config" / "prod.secret.json").write_text("{}", encoding="utf-8")
    (ws / "config" / "public.txt").write_text("ok", encoding="utf-8")

    policy_file = _write_policy(
        tmp_path / "policy.json",
        [str(ws)],
        denied_patterns=[".env", ".git", "config/*.json"],
    )
    pol = SandboxPolicy(policy_file, data_dir=tmp_path / "data")
    try:
        with pytest.raises(PermissionError):
            pol.validate_path("config/prod.secret.json")
        assert pol.validate_path("config/public.txt") == (ws / "config" / "public.txt").resolve()
    finally:
        pol.close()


def test_symlink_and_parent_junction_escapes_blocked(tmp_path: Path):
    ws = tmp_path / "workspace"
    outside = tmp_path / "outside"
    ws.mkdir()
    outside.mkdir()
    (outside / "leak.txt").write_text("outside-secret", encoding="utf-8")

    policy_file = _write_policy(tmp_path / "policy.json", [str(ws)])
    pol = SandboxPolicy(policy_file, data_dir=tmp_path / "data")
    try:
        # 1. Directory escape via symlink (Linux/Windows Dev Mode) or NTFS Junction (unprivileged Windows)
        escape_dir = ws / "escape_dir"
        created_link = False
        try:
            os.symlink(outside, escape_dir, target_is_directory=True)
            created_link = True
        except OSError:
            if os.name == "nt":
                import _winapi

                _winapi.CreateJunction(str(outside), str(escape_dir))
                created_link = True

        assert created_link, "Expected either os.symlink or NTFS junction to succeed"
        with pytest.raises(PermissionError):
            pol.validate_path("escape_dir/leak.txt")
        # Parent-link escape when creating a brand-new file (must_exist=False)
        with pytest.raises(PermissionError):
            pol.validate_path("escape_dir/new_created.txt", must_exist=False)

        # 2. Direct file symlink escape & write-through-symlink refusal
        file_link = ws / "file_link.txt"
        try:
            os.symlink(outside / "leak.txt", file_link)
            with pytest.raises(PermissionError):
                pol.validate_path("file_link.txt")
            with pytest.raises(PermissionError):
                pol.validate_path("file_link.txt", must_exist=False)
        except OSError:
            # Unprivileged Windows without SeCreateSymbolicLinkPrivilege: verify is_symlink branch explicitly
            orig_is_symlink = Path.is_symlink
            try:
                Path.is_symlink = lambda self: self.name == "file_link.txt" or orig_is_symlink(self)  # type: ignore[method-assign]
                with pytest.raises(PermissionError, match="symbolic link"):
                    pol.validate_path("file_link.txt", must_exist=False)
            finally:
                Path.is_symlink = orig_is_symlink  # type: ignore[method-assign]
    finally:
        pol.close()
