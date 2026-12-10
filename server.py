"""Local Workspace Remote MCP Server — Streamable HTTP + Built-in OAuth 2.1 + Graphify Knowledge Index."""

from __future__ import annotations

import argparse
import fnmatch
import os
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import uvicorn
from fastmcp import FastMCP
from starlette.middleware import Middleware
from starlette.middleware.cors import CORSMiddleware

from auth import OAuthASGIWrapper
from config import Settings
from knowledge import (
    build_workspace_brief,
    query_knowledge_graph,
    rebuild_knowledge_graph,
    trace_graph_path,
)
from oauth_store import OAuthStore
from runner import probe_bwrap, run_workspace_command
from sandbox import SandboxPolicy

SERVER_INSTRUCTIONS = (
    "You are connected to LocalWorkspaceMCP, a sandboxed remote workspace server. "
    "1) At the start of a session, call workspace_brief() first to load the [SYNCED] status, "
    "AGENTS.md constitution, LESSONS_LEARNED.md, and sanitized Graphify hubs. "
    "2) Use graph_query() and graph_path() to understand architecture and file relationships "
    "before reading multiple raw files with read_file(). "
    "3) Relative paths (e.g., '.', 'README.md') resolve against the primary workspace root; "
    "call list_dir('') to list all configured workspace roots."
)


def create_mcp_server(settings: Settings, policy: SandboxPolicy) -> FastMCP:
    """Create and register all 11 tools (7 workspace + 4 knowledge) on a FastMCP instance."""
    mcp = FastMCP("LocalWorkspaceMCP", instructions=SERVER_INSTRUCTIONS)

    @mcp.tool()
    def list_dir(path: str = "", max_depth: int = 2) -> str:
        """List directory tree inside allowed_dirs. Pass '' to list configured workspace roots."""
        policy.check_tool("list_dir")
        if path.strip() == "":
            roots = policy.allowed_dirs
            if not roots:
                raise PermissionError("No 'allowed_dirs' configured in policy.json.")
            if len(roots) > 1:
                policy.audit("list_dir", f"roots={len(roots)}")
                return "\n".join(str(r) for r in roots)
            root = roots[0]
        else:
            root = policy.validate_path(path, must_exist=True)

        if not root.is_dir():
            raise NotADirectoryError(f"Not a directory: {root}")

        depth_limit = max(1, min(int(max_depth), 5))
        lines: list[str] = [f"{root.name}/ ({root})"]
        seen_real: set[Path] = {root.resolve()}

        def walk(current: Path, depth: int, prefix: str) -> None:
            if depth > depth_limit or len(lines) >= 300:
                return
            try:
                entries = sorted(
                    current.iterdir(),
                    key=lambda p: (not p.is_dir(), p.name.lower()),
                )
            except PermissionError:
                return

            for entry in entries:
                if len(lines) >= 300:
                    return
                try:
                    resolved = entry.resolve(strict=False)
                except OSError:
                    continue
                if not any(resolved.is_relative_to(r) for r in policy.allowed_dirs):
                    continue
                if policy.is_denied_path(resolved, allow_knowledge_dir=False):
                    continue
                is_dir = entry.is_dir()
                if is_dir and policy.is_ignored_dir(entry.name):
                    continue
                marker = "/" if is_dir else ""
                lines.append(f"{prefix}{entry.name}{marker}")
                if is_dir:
                    if resolved in seen_real:
                        continue
                    seen_real.add(resolved)
                    walk(entry, depth + 1, prefix + "  ")

        walk(root, 1, "  ")
        policy.audit("list_dir", f"path={root} depth={depth_limit} items={len(lines)}")
        return policy.truncate("\n".join(lines))

    @mcp.tool()
    def read_file(path: str, start_line: int = 1, end_line: int = 200) -> str:
        """Read a UTF-8 text file by 1-indexed line range inside allowed_dirs."""
        policy.check_tool("read_file")
        target = policy.validate_path(path, must_exist=True)
        if not target.is_file():
            raise IsADirectoryError(f"Path is a directory, not a file: {target}")

        max_bytes = int(policy.data.get("max_file_bytes", 524288))
        size = target.stat().st_size
        if size > max_bytes:
            raise ValueError(
                f"File size ({size} bytes) exceeds max_file_bytes ({max_bytes})."
            )

        raw = target.read_bytes()
        if b"\x00" in raw[:4096]:
            raise ValueError(f"Refusing to read binary file as text: {target.name}")

        lines = raw.decode("utf-8", errors="replace").splitlines()
        total = len(lines)
        start = max(1, int(start_line))
        end = min(total, max(start, int(end_line))) if total > 0 else 0

        numbered = [f"{i}: {lines[i - 1]}" for i in range(start, end + 1)] if total > 0 else []
        header = f"File: {target} (lines {start}-{end}/{total})\n"
        policy.audit("read_file", f"path={target} lines={start}-{end}")
        return policy.truncate(header + "\n".join(numbered))

    @mcp.tool()
    def write_file(path: str, content: str, create_dirs: bool = False) -> str:
        """Create or overwrite a UTF-8 file inside allowed_dirs."""
        policy.check_tool("write_file")
        target = policy.validate_path(path, must_exist=False)

        max_bytes = int(policy.data.get("max_file_bytes", 524288))
        encoded = content.encode("utf-8")
        if len(encoded) > max_bytes:
            raise ValueError(f"Content ({len(encoded)} bytes) exceeds max_file_bytes ({max_bytes}).")

        if not target.parent.exists():
            if create_dirs:
                target.parent.mkdir(parents=True, exist_ok=True)
            else:
                raise FileNotFoundError(
                    f"Parent directory does not exist: {target.parent}. Pass create_dirs=True to create it."
                )

        target.write_bytes(encoded)
        policy.audit("write_file", f"path={target} bytes={len(encoded)}")
        return f"Wrote {len(encoded)} bytes to {target}"

    @mcp.tool()
    def edit_file(path: str, old_text: str, new_text: str) -> str:
        """Replace one exact, unique substring in a UTF-8 text file inside allowed_dirs."""
        policy.check_tool("edit_file")
        if not old_text:
            raise ValueError("old_text must not be empty.")
        target = policy.validate_path(path, must_exist=True)
        if not target.is_file():
            raise IsADirectoryError(f"Not a file: {target}")

        max_bytes = int(policy.data.get("max_file_bytes", 524288))
        if target.stat().st_size > max_bytes:
            raise ValueError(f"File exceeds max_file_bytes ({max_bytes}).")

        original = target.read_text(encoding="utf-8")
        occurrences = original.count(old_text)
        if occurrences == 0:
            raise ValueError("old_text not found in file.")
        if occurrences > 1:
            raise ValueError(
                f"Found {occurrences} occurrences of old_text. Provide more surrounding context for a unique match."
            )

        updated = original.replace(old_text, new_text, 1)
        encoded = updated.encode("utf-8")
        if len(encoded) > max_bytes:
            raise ValueError(f"Updated content ({len(encoded)} bytes) exceeds max_file_bytes ({max_bytes}).")

        target.write_bytes(encoded)
        policy.audit("edit_file", f"path={target} bytes={len(encoded)}")
        return f"Updated {target} successfully."

    @mcp.tool()
    def search_files(
        root_path: str = ".",
        glob_pattern: str = "*",
        max_results: int = 100,
    ) -> str:
        """Search files by basename or relative glob pattern inside allowed_dirs."""
        policy.check_tool("search_files")
        root = policy.validate_path(root_path, must_exist=True)
        if not root.is_dir():
            raise NotADirectoryError(f"Not a directory: {root}")

        limit = max(1, min(int(max_results), 300))
        matches: list[str] = []

        for dirpath, dirnames, filenames in os.walk(root):
            current_dir = Path(dirpath)
            safe_dirs: list[str] = []
            for d in dirnames:
                dpath = current_dir / d
                if dpath.is_symlink() or policy.is_ignored_dir(d):
                    continue
                resolved_d = dpath.resolve(strict=False)
                if not any(resolved_d.is_relative_to(r) for r in policy.allowed_dirs):
                    continue
                if policy.is_denied_path(resolved_d, allow_knowledge_dir=False):
                    continue
                safe_dirs.append(d)
            dirnames[:] = sorted(safe_dirs, key=str.lower)

            for fname in sorted(filenames, key=str.lower):
                fpath = current_dir / fname
                if fpath.is_symlink():
                    continue
                resolved_f = fpath.resolve(strict=False)
                if not any(resolved_f.is_relative_to(r) for r in policy.allowed_dirs):
                    continue
                if policy.is_denied_path(resolved_f, allow_knowledge_dir=False):
                    continue
                rel = fpath.relative_to(root).as_posix()
                if fnmatch.fnmatch(fname, glob_pattern) or fnmatch.fnmatch(rel, glob_pattern):
                    matches.append(rel)
                    if len(matches) >= limit:
                        break
            if len(matches) >= limit:
                break

        policy.audit("search_files", f"root={root} pattern={glob_pattern!r} hits={len(matches)}")
        if not matches:
            return "No matching files found."
        return policy.truncate("\n".join(matches))

    @mcp.tool()
    def grep_text(
        root_path: str = ".",
        query: str = "",
        file_glob: str = "*",
        regex: bool = False,
        case_sensitive: bool = False,
        max_matches: int = 50,
    ) -> str:
        """Search plain text or regex across UTF-8 text files inside allowed_dirs."""
        policy.check_tool("grep_text")
        if not query:
            raise ValueError("query must not be empty.")
        root = policy.validate_path(root_path, must_exist=True)
        limit = max(1, min(int(max_matches), 200))
        max_bytes = int(policy.data.get("max_file_bytes", 524288))

        flags = 0 if case_sensitive else re.IGNORECASE
        try:
            pattern = re.compile(query if regex else re.escape(query), flags)
        except re.error as exc:
            raise ValueError(f"Invalid regular expression: {exc}") from exc

        files_to_scan: list[Path] = []
        if root.is_file():
            files_to_scan.append(root)
        else:
            for dirpath, dirnames, filenames in os.walk(root):
                current_dir = Path(dirpath)
                safe_dirs: list[str] = []
                for d in dirnames:
                    dpath = current_dir / d
                    if dpath.is_symlink() or policy.is_ignored_dir(d):
                        continue
                    resolved_d = dpath.resolve(strict=False)
                    if not any(resolved_d.is_relative_to(r) for r in policy.allowed_dirs):
                        continue
                    if policy.is_denied_path(resolved_d, allow_knowledge_dir=False):
                        continue
                    safe_dirs.append(d)
                dirnames[:] = sorted(safe_dirs, key=str.lower)

                for fname in sorted(filenames, key=str.lower):
                    if not fnmatch.fnmatch(fname, file_glob):
                        continue
                    fpath = current_dir / fname
                    if fpath.is_symlink():
                        continue
                    resolved_f = fpath.resolve(strict=False)
                    if not any(resolved_f.is_relative_to(r) for r in policy.allowed_dirs):
                        continue
                    if not policy.is_denied_path(resolved_f, allow_knowledge_dir=False):
                        files_to_scan.append(fpath)

        results: list[str] = []
        for fpath in files_to_scan:
            if len(results) >= limit:
                break
            try:
                if fpath.stat().st_size > max_bytes:
                    continue
                raw = fpath.read_bytes()
                if b"\x00" in raw[:4096]:
                    continue
                text = raw.decode("utf-8", errors="replace")
            except OSError:
                continue

            rel = fpath.relative_to(root).as_posix() if root.is_dir() else fpath.name
            for lineno, line in enumerate(text.splitlines(), start=1):
                if pattern.search(line):
                    results.append(f"{rel}:{lineno}: {line.strip()}")
                    if len(results) >= limit:
                        break

        policy.audit("grep_text", f"root={root} query={query!r} hits={len(results)}")
        if not results:
            return "No matches found."
        return policy.truncate("\n".join(results))

    @mcp.tool()
    def run_command(command: str, cwd: str = ".") -> str:
        """Run a command inside allowed_dirs (bubblewrap isolated on Linux VPS; strict git-only on Windows)."""
        policy.check_tool("run_command")
        work_dir = policy.validate_path(cwd, must_exist=True)
        return run_workspace_command(
            command,
            work_dir,
            policy,
            exec_mode=settings.exec_mode,
        )

    @mcp.tool()
    def workspace_brief(root_path: str = ".") -> str:
        """One-shot session bootstrap: [SYNCED] receipt, sanitized Graphify hubs, AGENTS.md and LESSONS_LEARNED.md."""
        return build_workspace_brief(policy, root_path=root_path)

    @mcp.tool()
    def graph_query(
        query: str,
        root_path: str = ".",
        mode: str = "bfs",
        max_depth: int = 2,
        max_nodes: int = 25,
    ) -> str:
        """Query sanitized graphify-out/graph.json via keyword matching and BFS/DFS traversal."""
        return query_knowledge_graph(
            policy,
            query,
            root_path=root_path,
            mode=mode,
            max_depth=max_depth,
            max_nodes=max_nodes,
        )

    @mcp.tool()
    def graph_path(
        source: str,
        target: str = "",
        root_path: str = ".",
    ) -> str:
        """Find shortest path between two concepts in graph.json, or explain one node when target is empty."""
        return trace_graph_path(policy, source, target=target, root_path=root_path)

    @mcp.tool()
    def graph_rebuild(root_path: str = ".", force: bool = False) -> str:
        """Rebuild/update code AST knowledge graph via installed `graphify update <root>` (no LLM needed)."""
        return rebuild_knowledge_graph(policy, root_path=root_path, force=force)

    return mcp


def create_app(
    settings: Settings | None = None,
    *,
    policy: SandboxPolicy | None = None,
    store: OAuthStore | None = None,
) -> tuple[Any, Settings, SandboxPolicy, OAuthStore]:
    """Assemble the complete ASGI application (CORS -> OAuth 2.1 raw ASGI -> FastMCP Streamable HTTP)."""
    cfg = settings or Settings.from_env()
    pol = policy or SandboxPolicy(cfg.policy_file, data_dir=cfg.data_dir)
    oauth_store = store or OAuthStore(cfg.data_dir / "oauth.db", cfg.secret_key)

    mcp = create_mcp_server(cfg, pol)

    middlewares = [
        Middleware(
            CORSMiddleware,
            allow_origins=list(cfg.cors_origins),
            allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
            allow_headers=[
                "Authorization",
                "X-API-Key",
                "Content-Type",
                "Accept",
                "mcp-protocol-version",
                "mcp-session-id",
            ],
            expose_headers=["mcp-session-id"],
        ),
        Middleware(
            OAuthASGIWrapper,
            settings=cfg,
            store=oauth_store,
            mcp_path="/mcp",
        ),
    ]

    # Allow loopback + configured public host (behind Tailscale Funnel / Cloudflare Tunnel)
    allowed_hosts: list[str] = [
        "127.0.0.1:*",
        "localhost:*",
        "[::1]:*",
        "testserver",
        "testserver:*",
    ]
    if cfg.public_url:
        host_only = urlparse(cfg.public_url).hostname
        if host_only:
            allowed_hosts.extend([host_only, f"{host_only}:*"])

    app = mcp.http_app(
        path="/mcp",
        middleware=middlewares,
        stateless_http=cfg.stateless_http,
        transport="streamable-http",
        allowed_hosts=allowed_hosts if cfg.public_url else None,
    )
    return app, cfg, pol, oauth_store


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Local Workspace Remote MCP Server")
    parser.add_argument(
        "--revoke-all",
        action="store_true",
        help="Revoke all persisted OAuth tokens and pending auth codes, then exit.",
    )
    parser.add_argument(
        "--check-bwrap",
        action="store_true",
        help="Verify bubblewrap isolated sandbox works on this machine, then exit.",
    )
    args = parser.parse_args(argv)

    if args.check_bwrap:
        ok, detail = probe_bwrap()
        print(("OK: " if ok else "FAIL: ") + detail)
        return 0 if ok else 1

    settings = Settings.from_env()
    if args.revoke_all:
        store = OAuthStore(settings.data_dir / "oauth.db", settings.secret_key)
        count = store.revoke_all_tokens()
        print(f"Revoked {count} stored OAuth token(s) and cleared pending auth codes.")
        return 0

    app, cfg, _, _ = create_app(settings)
    if cfg.exec_mode == "isolated":
        ok, detail = probe_bwrap()
        if not ok:
            print(f"[WARNING] {detail}", file=sys.stderr)

    uvicorn.run(app, host=cfg.host, port=cfg.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
