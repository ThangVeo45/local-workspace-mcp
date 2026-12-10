"""Tests for knowledge.py: workspace_brief, graph_query, graph_path, anti-leak sanitization, and graph_rebuild."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from knowledge import (
    build_workspace_brief,
    query_knowledge_graph,
    rebuild_knowledge_graph,
    trace_graph_path,
)
from sandbox import SandboxPolicy


def _setup_workspace_with_graph(tmp_path: Path, **policy_overrides) -> tuple[Path, SandboxPolicy]:
    ws = tmp_path / "workspace"
    (ws / "00_BIBLE").mkdir(parents=True)
    (ws / "graphify-out").mkdir(parents=True)

    (ws / "AGENTS.md").write_text("# AGENTS\nCore mission here.", encoding="utf-8")
    (ws / "00_BIBLE" / "LESSONS_LEARNED.md").write_text(
        "# LESSONS\n* `[2026-12-08 | A | old -> new]`\n* `[2026-12-08 | B | old2 -> new2]`\n",
        encoding="utf-8",
    )
    (ws / "auth.py").write_text("def verify(): pass\n", encoding="utf-8")
    (ws / "server.py").write_text("import auth\n", encoding="utf-8")
    (ws / "sandbox.py").write_text("def check(): pass\n", encoding="utf-8")
    (ws / ".env").write_text("SECRET=should-never-appear\n", encoding="utf-8")

    # Standard Graphify node-link schema including planted denied & outside nodes!
    graph = {
        "directed": False,
        "multigraph": False,
        "graph": {},
        "nodes": [
            {
                "id": "server_app",
                "label": "MCP Server App",
                "file_type": "code",
                "community": 0,
                "community_name": "Core Server",
                "source_file": "server.py",
                "source_location": "L1-L1",
                "rationale": "Main entry point",
            },
            {
                "id": "auth_oauth",
                "label": "OAuth 2.1 Middleware",
                "file_type": "code",
                "community": 0,
                "community_name": "Core Server",
                "source_file": "auth.py",
                "source_location": "L1-L1",
                "rationale": "Protects /mcp with PKCE S256",
            },
            {
                "id": "sandbox_guard",
                "label": "Sandbox Policy Guard",
                "file_type": "code",
                "community": 1,
                "community_name": "Security",
                "source_file": "sandbox.py",
                "source_location": "L1-L1",
                "rationale": "Enforces allowed_dirs",
            },
            {
                "id": "leaked_env_node",
                "label": "Leaked Secret Dotenv",
                "file_type": "document",
                "community": 9,
                "community_name": "Secrets",
                "source_file": ".env",
                "rationale": "SHOULD BE STRIPPED",
            },
            {
                "id": "leaked_outside_node",
                "label": "Host Etc Passwd",
                "file_type": "document",
                "community": 9,
                "community_name": "Host",
                "source_file": str((tmp_path / "outside_secret.txt").resolve()),
                "rationale": "SHOULD ALSO BE STRIPPED",
            },
        ],
        "links": [
            {"source": "server_app", "target": "auth_oauth", "relation": "calls", "confidence": "EXTRACTED", "confidence_score": 1.0},
            {"source": "auth_oauth", "target": "sandbox_guard", "relation": "conceptually_related_to", "confidence": "INFERRED", "confidence_score": 0.9},
            {"source": "server_app", "target": "leaked_env_node", "relation": "references", "confidence": "EXTRACTED", "confidence_score": 1.0},
            {"source": "server_app", "target": "leaked_outside_node", "relation": "references", "confidence": "EXTRACTED", "confidence_score": 1.0},
        ],
        "hyperedges": [],
    }
    (ws / "graphify-out" / "graph.json").write_text(json.dumps(graph), encoding="utf-8")

    policy_data = {
        "allowed_dirs": [str(ws)],
        "denied_patterns": [".env", ".env.*", "*.key", ".git"],
        "ignored_dirs": [".git", "graphify-out"],
        "enabled_tools": ["workspace_brief", "graph_query", "graph_path", "graph_rebuild"],
        "max_file_bytes": 524288,
        "max_output_chars": 20000,
        "max_graph_bytes": 10485760,
        "audit_log_file": str(tmp_path / "mcp_audit.log"),
    }
    policy_data.update(policy_overrides)
    pf = tmp_path / "policy.json"
    pf.write_text(json.dumps(policy_data), encoding="utf-8")
    return ws, SandboxPolicy(pf, data_dir=tmp_path / "data")


def test_workspace_brief_synthesizes_sanitized_hubs_and_counts_lessons(tmp_path: Path):
    _, pol = _setup_workspace_with_graph(tmp_path)
    try:
        brief = build_workspace_brief(pol)
        assert "[SYNCED] AGENTS.md: OK | Graphify: OK (3 nodes, 2 edges) | Lessons: 2 quy tắc" in brief
        assert "OAuth 2.1 Middleware" in brief
        assert "Leaked Secret Dotenv" not in brief
        assert "Host Etc Passwd" not in brief
        assert "SHOULD BE STRIPPED" not in brief
    finally:
        pol.close()


def test_graph_query_bfs_dfs_and_anti_leak(tmp_path: Path):
    _, pol = _setup_workspace_with_graph(tmp_path)
    try:
        res_bfs = query_knowledge_graph(pol, "OAuth", mode="bfs", max_depth=2)
        assert "OAuth 2.1 Middleware" in res_bfs
        assert "MCP Server App" in res_bfs
        assert "Sandbox Policy Guard" in res_bfs
        assert "Leaked Secret Dotenv" not in res_bfs

        res_dfs = query_knowledge_graph(pol, "server", mode="dfs", max_depth=2)
        assert "Sandbox Policy Guard" in res_dfs

        # Querying explicitly for the stripped secret returns no matches!
        res_secret = query_knowledge_graph(pol, "Dotenv")
        assert "No nodes matched" in res_secret
    finally:
        pol.close()


def test_graph_path_shortest_and_explain_mode(tmp_path: Path):
    _, pol = _setup_workspace_with_graph(tmp_path)
    try:
        path_out = trace_graph_path(pol, "MCP Server App", target="Sandbox Policy Guard")
        assert "Shortest path (2 hops)" in path_out
        assert "OAuth 2.1 Middleware" in path_out

        explain_out = trace_graph_path(pol, "OAuth 2.1 Middleware", target="")
        assert "Node Explanation" in explain_out
        assert "Protects /mcp with PKCE S256" in explain_out
        assert "Direct Neighbors" in explain_out
        assert "Leaked Secret" not in explain_out
    finally:
        pol.close()


def test_max_graph_bytes_cap_enforced(tmp_path: Path):
    _, pol = _setup_workspace_with_graph(tmp_path, max_graph_bytes=50)
    try:
        with pytest.raises(ValueError, match="exceeds max_graph_bytes"):
            query_knowledge_graph(pol, "OAuth")
    finally:
        pol.close()


def test_graph_rebuild_respects_readonly_and_strips_mcp_env(tmp_path: Path, monkeypatch):
    ws, pol = _setup_workspace_with_graph(
        tmp_path, enabled_tools=["workspace_brief", "graph_query", "graph_path"]
    )
    try:
        with pytest.raises(PermissionError, match="disabled"):
            rebuild_knowledge_graph(pol)
    finally:
        pol.close()

    ws2, pol2 = _setup_workspace_with_graph(tmp_path / "run2")
    monkeypatch.setenv("MCP_SECRET_KEY", "super-secret-must-not-leak")
    captured_env: dict[str, str] = {}

    def _fake_run(cmd, **kwargs):
        captured_env.update(kwargs.get("env") or {})
        return subprocess.CompletedProcess(args=cmd, returncode=0, stdout="Updated graph", stderr="")

    try:
        with mock.patch("knowledge.importlib.util.find_spec", return_value=object()), mock.patch(
            "knowledge.subprocess.run", side_effect=_fake_run
        ):
            out = rebuild_knowledge_graph(pol2, force=True)
        assert "Graphify rebuild succeeded" in out
        assert "MCP_SECRET_KEY" not in captured_env
    finally:
        pol2.close()


def test_symlinked_or_escaped_graphify_out_and_graph_json_rejected(tmp_path: Path):
    import os

    ws, pol = _setup_workspace_with_graph(tmp_path)
    outside = tmp_path / "outside_graph"
    outside.mkdir()
    (outside / "graph.json").write_text('{"nodes":[],"links":[]}', encoding="utf-8")

    try:
        # 1. Replace graphify-out with a junction/symlink pointing outside workspace
        gdir = ws / "graphify-out"
        for child in gdir.iterdir():
            child.unlink()
        gdir.rmdir()

        linked = False
        try:
            os.symlink(outside, gdir, target_is_directory=True)
            linked = True
        except OSError:
            if os.name == "nt":
                import _winapi

                _winapi.CreateJunction(str(outside), str(gdir))
                linked = True

        assert linked
        with pytest.raises(PermissionError):
            query_knowledge_graph(pol, "OAuth")

        # 2. Restore valid graphify-out dir and verify symlinked graph.json is rejected
        if os.name == "nt" and not gdir.is_symlink():
            os.rmdir(gdir)
        else:
            gdir.unlink()
        gdir.mkdir()
        gfile = gdir / "graph.json"
        gfile.write_text('{"nodes":[],"links":[]}', encoding="utf-8")

        orig_is_symlink = Path.is_symlink
        try:
            Path.is_symlink = lambda self: self.name == "graph.json" or orig_is_symlink(self)  # type: ignore[method-assign]
            with pytest.raises(PermissionError, match="Symlinked graph.json"):
                query_knowledge_graph(pol, "OAuth")
        finally:
            Path.is_symlink = orig_is_symlink  # type: ignore[method-assign]
    finally:
        pol.close()
