"""End-to-end HTTP ASGI tests against the real FastMCP Streamable HTTP app + OAuth 2.1 + 11 tools."""

from __future__ import annotations

import json
import os
import re
import secrets
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from auth import compute_s256_challenge
from config import Settings
from server import create_app


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    assert m is not None
    return m.group(1)


def _parse_mcp_response(resp: httpx.Response) -> dict:
    ctype = resp.headers.get("content-type", "")
    if "text/event-stream" in ctype:
        for line in resp.text.splitlines():
            if line.startswith("data:"):
                payload = line[5:].strip()
                if payload:
                    return json.loads(payload)
        raise AssertionError(f"No JSON-RPC data line in SSE response: {resp.text!r}")
    return resp.json()


async def _obtain_oauth_access_token(client: httpx.AsyncClient, passphrase: str) -> str:
    redirect_uri = "https://oauth-redirect.googleusercontent.com/r/e2e-test"
    reg = await client.post(
        "/oauth/register",
        json={"client_name": "Gemini E2E", "redirect_uris": [redirect_uri]},
    )
    assert reg.status_code == 201
    cid = reg.json()["client_id"]

    verifier = secrets.token_urlsafe(40)
    challenge = compute_s256_challenge(verifier)
    g = await client.get(
        "/oauth/authorize",
        params={
            "response_type": "code",
            "client_id": cid,
            "redirect_uri": redirect_uri,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        },
    )
    assert g.status_code == 200
    p = await client.post(
        "/oauth/authorize",
        data={"csrf_token": _extract_csrf(g.text), "decision": "approve", "passphrase": passphrase},
        follow_redirects=False,
    )
    assert p.status_code == 302
    code = parse_qs(urlsplit(p.headers["location"]).query)["code"][0]

    tok = await client.post(
        "/oauth/token",
        data={
            "grant_type": "authorization_code",
            "client_id": cid,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": verifier,
        },
    )
    assert tok.status_code == 200
    return tok.json()["access_token"]


@pytest.mark.anyio
async def test_mcp_server_end_to_end_11_tools_hot_reload_and_audit(tmp_path: Path):
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "AGENTS.md").write_text("# Test Project\n", encoding="utf-8")
    (ws / "hello.txt").write_text("line1\nhello world\nline3\n", encoding="utf-8")

    policy_file = tmp_path / "policy.json"
    audit_log = tmp_path / "mcp_audit.log"
    policy_data = {
        "allowed_dirs": [str(ws)],
        "denied_patterns": [".env", ".env.*", "*.key", ".git"],
        "ignored_dirs": [".git", "graphify-out"],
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
        "command_timeout_sec": 15,
        "max_output_chars": 20000,
        "audit_log_file": str(audit_log),
    }
    policy_file.write_text(json.dumps(policy_data), encoding="utf-8")

    secret = "e2e-owner-secret-key-1234567890"
    settings = Settings.from_env(
        {
            "MCP_SECRET_KEY": secret,
            "MCP_POLICY_FILE": str(policy_file),
            "MCP_DATA_DIR": str(tmp_path / "data"),
            "MCP_PUBLIC_URL": "https://vps.tail1234.ts.net",
            "MCP_EXEC_MODE": "strict",
            "MCP_STATELESS_HTTP": "true",
        },
        load_dotenv_file=False,
    )
    app, _, pol, _ = create_app(settings)

    mcp_headers_base = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }

    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
                # 1. Health & unauth 401
                assert (await client.get("/health")).status_code == 200
                unauth = await client.post("/mcp", headers=mcp_headers_base, json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
                assert unauth.status_code == 401
                assert "resource_metadata=" in unauth.headers["www-authenticate"]

                # 2. Full OAuth login
                access_token = await _obtain_oauth_access_token(client, secret)
                headers = {**mcp_headers_base, "Authorization": f"Bearer {access_token}"}

                # 3. MCP initialize
                init_resp = await client.post(
                    "/mcp",
                    headers=headers,
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "pytest-client", "version": "1.0"},
                        },
                    },
                )
                assert init_resp.status_code == 200
                init_json = _parse_mcp_response(init_resp)
                assert "result" in init_json

                # 4. tools/list must expose all 11 tools
                list_resp = await client.post(
                    "/mcp",
                    headers=headers,
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                )
                assert list_resp.status_code == 200
                tools = {t["name"] for t in _parse_mcp_response(list_resp)["result"]["tools"]}
                assert tools == {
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
                }

                async def call_tool(req_id: int, name: str, arguments: dict) -> dict:
                    resp = await client.post(
                        "/mcp",
                        headers=headers,
                        json={
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "method": "tools/call",
                            "params": {"name": name, "arguments": arguments},
                        },
                    )
                    assert resp.status_code == 200
                    return _parse_mcp_response(resp)["result"]

                # 5. Exercise workspace & knowledge tools
                res_list = await call_tool(3, "list_dir", {"path": ""})
                assert "hello.txt" in res_list["content"][0]["text"]

                res_write = await call_tool(4, "write_file", {"path": "notes.md", "content": "alpha\nbeta\n"})
                assert not res_write.get("isError")

                res_edit = await call_tool(5, "edit_file", {"path": "notes.md", "old_text": "beta", "new_text": "gamma"})
                assert not res_edit.get("isError")

                res_read = await call_tool(6, "read_file", {"path": "notes.md"})
                assert "2: gamma" in res_read["content"][0]["text"]

                res_search = await call_tool(7, "search_files", {"glob_pattern": "*.md"})
                assert "notes.md" in res_search["content"][0]["text"]

                res_grep = await call_tool(8, "grep_text", {"query": "gamma"})
                assert "notes.md:2: gamma" in res_grep["content"][0]["text"]

                res_brief = await call_tool(9, "workspace_brief", {})
                assert "[SYNCED] AGENTS.md: OK" in res_brief["content"][0]["text"]

                # Strict mode blocks python interpreter
                res_cmd_err = await call_tool(10, "run_command", {"command": "python -c 'print(1)'"})
                assert res_cmd_err.get("isError") is True

                # 6. Hot-reload to Read-Only mode without restarting server!
                time.sleep(0.05)
                policy_data["enabled_tools"] = [
                    "list_dir",
                    "read_file",
                    "search_files",
                    "grep_text",
                    "workspace_brief",
                    "graph_query",
                    "graph_path",
                ]
                policy_file.write_text(json.dumps(policy_data), encoding="utf-8")
                os.utime(policy_file, (time.time() + 3, time.time() + 3))

                res_ro_write = await call_tool(11, "write_file", {"path": "blocked.txt", "content": "nope"})
                assert res_ro_write.get("isError") is True
                res_ro_rebuild = await call_tool(12, "graph_rebuild", {})
                assert res_ro_rebuild.get("isError") is True

                # 7. Audit log recorded calls and NEVER leaked secret or access token
                audit_text = audit_log.read_text(encoding="utf-8")
                assert "tool=write_file" in audit_text
                assert "tool=workspace_brief" in audit_text
                assert secret not in audit_text
                assert access_token not in audit_text
    finally:
        pol.close()


@pytest.mark.anyio
async def test_quick_tunnel_host_header_works_when_public_url_unset(tmp_path: Path):
    """Verify Step 0 Cloudflare Quick Tunnel works without MCP_PUBLIC_URL pre-configured."""
    ws = tmp_path / "workspace"
    ws.mkdir()
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(
        json.dumps({"allowed_dirs": [str(ws)], "enabled_tools": ["list_dir"]}),
        encoding="utf-8",
    )
    secret = "quick-tunnel-secret-key-1234567890"
    settings = Settings.from_env(
        {
            "MCP_SECRET_KEY": secret,
            "MCP_POLICY_FILE": str(policy_file),
            "MCP_DATA_DIR": str(tmp_path / "data"),
            "MCP_EXEC_MODE": "strict",
        },
        load_dotenv_file=False,
    )
    app, _, pol, _ = create_app(settings)
    try:
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport,
                base_url="http://demo-random.trycloudflare.com",
                headers={
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": "demo-random.trycloudflare.com",
                },
            ) as client:
                unauth = await client.post("/mcp")
                assert unauth.status_code == 401
                assert (
                    'resource_metadata="https://demo-random.trycloudflare.com/.well-known/oauth-protected-resource/mcp"'
                    in unauth.headers["www-authenticate"]
                )
                token = await _obtain_oauth_access_token(client, secret)
                init_resp = await client.post(
                    "/mcp",
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json",
                        "Accept": "application/json, text/event-stream",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "initialize",
                        "params": {
                            "protocolVersion": "2025-03-26",
                            "capabilities": {},
                            "clientInfo": {"name": "quick-tunnel-test", "version": "1.0"},
                        },
                    },
                )
                assert init_resp.status_code == 200
                assert "result" in _parse_mcp_response(init_resp)
    finally:
        pol.close()
