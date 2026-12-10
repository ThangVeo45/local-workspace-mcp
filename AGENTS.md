# AGENTS.md — Architecture & Engineering Guide for AI Coding Agents

This file gives AI coding assistants (Antigravity, Claude Code, Cursor, Codex, Gemini, etc.) a concise technical map of the repository.

## 1. Purpose
`local-workspace-mcp` is a self-hosted **Remote MCP Server** speaking **Streamable HTTP** (`/mcp`) with a built-in **OAuth 2.1 Authorization Server** (RFC 9728, RFC 8414, Dynamic Client Registration, PKCE `S256`) and multi-layered workspace sandboxing so Web/Mobile AI clients can safely inspect, edit, and run commands inside explicitly permitted directories.

## 2. Module Map
- `server.py` — ASGI app factory (`create_app`), FastMCP tool registration (11 tools), CORS + host validation, and CLI flags (`--check-bwrap`, `--revoke-all`).
- `auth.py` — Raw ASGI middleware (`OAuthASGIWrapper`) implementing OAuth 2.1 endpoints (`/.well-known/*`, `/oauth/register`, `/oauth/authorize`, `/oauth/token`, `/oauth/revoke`), CSRF protection, IP/global rate-limiting, and optional constant-time static Bearer auth.
- `oauth_store.py` — SQLite (WAL mode) persistence storing `HMAC-SHA256` token digests (never plaintext tokens), single-use auth codes, and refresh token rotation.
- `sandbox.py` — `SandboxPolicy` enforcing `allowed_dirs` (`Path.resolve()` + `is_relative_to()`), `denied_patterns` secret blocking, `policy.json` mtime/size hot-reloading, output truncation, and append-only audit logging (`mcp_audit.log`).
- `runner.py` — Command execution engine supporting two modes:
  - `isolated` (Linux default): `bubblewrap` (`bwrap`) user/mount/PID/IPC/UTS/net namespace isolation, masking denied workspace files with `/dev/null` and `.git/hooks` with `--tmpfs`, fail-closed if `bwrap` is unavailable.
  - `strict` (Windows/local default): `shell=False`, hardcoded interpreter/runner ban (`FORBIDDEN_INTERPRETERS`), command/subcommand allowlists, and `git` flag/argument escape blocking.
- `knowledge.py` — Sealed gateway over `graphify-out/graph.json` stripping any node/edge referencing denied or out-of-bounds files (`workspace_brief`, `graph_query`, `graph_path`, `graph_rebuild`).
- `config.py` — Environment configuration loader (`Settings.from_env()`) with strict startup validation.

## 3. Core Invariants (Do Not Break)
1. **Raw ASGI Only:** Never replace `OAuthASGIWrapper` with Starlette `BaseHTTPMiddleware`; `BaseHTTPMiddleware` buffers responses and breaks MCP Streamable HTTP / SSE streaming.
2. **Path & Symlink Containment:** Every filesystem tool must validate resolved targets through `SandboxPolicy` before opening or mutating files. `graphify-out/` must remain blocked from raw `list_dir`/`read_file` and accessed only via sanitized `knowledge.py` helpers.
3. **Fail-Closed Command Execution:** Never enable `shell=True`. In `isolated` mode, abort if `probe_bwrap()` fails rather than falling back to unsandboxed host execution. In `strict` mode, never allow arbitrary language interpreters or shell binaries.
4. **Secret Hygiene:** Never log or persist raw `MCP_SECRET_KEY`, OAuth bearer tokens, or authorization codes; always strip `MCP_*` environment variables (`_sanitized_host_env()`) from child processes.
5. **Cross-Platform Compatibility:** Maintain UTF-8 file I/O, executable resolution via `shutil.which()`, and clean `pytest` passes on both Windows (`strict`) and Linux (`isolated`).

## 4. Verification Commands
Run the full test suite (including negative security and OAuth flow tests) after any change:
```bash
pytest -q
```
