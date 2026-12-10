"""Graphify & Knowledge Index layer: sanitized workspace brief, graph query/path, and rebuild."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict, deque
from pathlib import Path
from typing import Any

from runner import _sanitized_host_env
from sandbox import SandboxPolicy

DEFAULT_MAX_GRAPH_BYTES = 10 * 1024 * 1024  # 10 MB
REBUILD_TIMEOUT_SEC = 60


def _node_text_haystack(node: dict[str, Any]) -> str:
    fields = (
        str(node.get("label", "")),
        str(node.get("norm_label", "")),
        str(node.get("id", "")),
        str(node.get("source_file", "")),
        str(node.get("community_name", "")),
        str(node.get("rationale", "")),
    )
    return " ".join(fields).lower()


def _tokenize_query(text: str) -> list[str]:
    return [tok for tok in re.findall(r"[\w\-\.]+", text.lower()) if len(tok) >= 2]


def _score_node(node: dict[str, Any], raw_query: str, tokens: list[str]) -> float:
    q_lower = raw_query.strip().lower()
    if not q_lower:
        return 0.0
    label = str(node.get("label", "")).lower()
    nid = str(node.get("id", "")).lower()
    src = str(node.get("source_file", "")).lower()
    hay = _node_text_haystack(node)

    score = 0.0
    if q_lower == label or q_lower == nid:
        score += 100.0
    elif q_lower in label or q_lower in nid:
        score += 40.0
    elif q_lower in src:
        score += 25.0
    elif q_lower in hay:
        score += 15.0

    for tok in tokens:
        if tok in label:
            score += 8.0
        elif tok in nid or tok in src:
            score += 5.0
        elif tok in hay:
            score += 2.0
    return score


def load_sanitized_graph(
    policy: SandboxPolicy, root_path: str = "."
) -> tuple[Path, list[dict[str, Any]], list[dict[str, Any]]]:
    """Load graphify-out/graph.json through the sealed gateway and strip any denied nodes/edges."""
    root, gdir = policy.validate_knowledge_dir(root_path)
    graph_file = gdir / "graph.json"
    if not graph_file.exists():
        return root, [], []
    if graph_file.is_symlink():
        raise PermissionError("Symlinked graph.json is not allowed.")

    resolved = graph_file.resolve(strict=False)
    if not resolved.is_relative_to(gdir):
        raise PermissionError("graph.json resolves outside graphify-out/.")

    max_bytes = int(policy.data.get("max_graph_bytes", DEFAULT_MAX_GRAPH_BYTES))
    size = resolved.stat().st_size
    if size > max_bytes:
        raise ValueError(
            f"graph.json ({size} bytes) exceeds max_graph_bytes ({max_bytes})."
        )

    raw = json.loads(resolved.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Invalid graph.json format: root must be a JSON object.")

    raw_nodes = raw.get("nodes", [])
    raw_links = raw.get("links", raw.get("edges", []))
    if not isinstance(raw_nodes, list) or not isinstance(raw_links, list):
        raise ValueError("Invalid graph.json format: nodes/links must be lists.")

    allowed_nodes: list[dict[str, Any]] = []
    allowed_ids: set[str] = set()
    for node in raw_nodes:
        if not isinstance(node, dict):
            continue
        nid = str(node.get("id", "")).strip()
        if not nid:
            continue
        src = node.get("source_file")
        if not policy.is_node_source_allowed(root, str(src) if src else None):
            continue
        allowed_nodes.append(node)
        allowed_ids.add(nid)

    allowed_links: list[dict[str, Any]] = []
    for link in raw_links:
        if not isinstance(link, dict):
            continue
        u = str(link.get("source", "")).strip()
        v = str(link.get("target", "")).strip()
        if u not in allowed_ids or v not in allowed_ids:
            continue
        src = link.get("source_file")
        if not policy.is_node_source_allowed(root, str(src) if src else None):
            continue
        allowed_links.append(link)

    return root, allowed_nodes, allowed_links


def _build_adjacency(
    links: list[dict[str, Any]],
) -> dict[str, list[tuple[str, dict[str, Any]]]]:
    adj: dict[str, list[tuple[str, dict[str, Any]]]] = defaultdict(list)
    for link in links:
        u = str(link["source"])
        v = str(link["target"])
        adj[u].append((v, link))
        if u != v:
            adj[v].append((u, link))
    return adj


def _format_node_line(node: dict[str, Any]) -> str:
    label = node.get("label") or node.get("id")
    ftype = node.get("file_type", "concept")
    comm = node.get("community_name")
    src = node.get("source_file")
    loc = node.get("source_location")
    meta_parts = [str(ftype)]
    if comm:
        meta_parts.append(f"community={comm}")
    if src:
        meta_parts.append(f"{src}:{loc}" if loc else str(src))
    line = f"- **{label}** (`{node['id']}`) [{', '.join(meta_parts)}]"
    rationale = node.get("rationale")
    if rationale:
        line += f"\n  Rationale: {rationale}"
    return line


def _read_bounded_doc(path: Path, max_chars: int, max_file_bytes: int) -> str | None:
    if not path.exists() or not path.is_file() or path.is_symlink():
        return None
    if path.stat().st_size > max_file_bytes:
        return f"[Skipped: file exceeds max_file_bytes ({max_file_bytes})]"
    text = path.read_text(encoding="utf-8", errors="replace").strip()
    if len(text) > max_chars:
        return text[:max_chars].rstrip() + "\n... [excerpt truncated]"
    return text


def _count_lessons(lessons_text: str) -> int:
    return sum(
        1
        for line in lessons_text.splitlines()
        if re.match(r"^\s*[\*\-]\s+`?\[", line)
    )


def build_workspace_brief(policy: SandboxPolicy, root_path: str = ".") -> str:
    """One-shot session bootstrap: [SYNCED] status, sanitized graph hubs, AGENTS.md & LESSONS_LEARNED.md."""
    policy.check_tool("workspace_brief")
    root, nodes, links = load_sanitized_graph(policy, root_path)
    max_bytes = int(policy.data.get("max_file_bytes", 524288))

    agents_path = root / "AGENTS.md"
    agents_text: str | None = None
    if agents_path.exists() and not policy.is_denied_path(agents_path.resolve(strict=False)):
        agents_text = _read_bounded_doc(agents_path, 2500, max_bytes)

    lessons_path = root / "00_BIBLE" / "LESSONS_LEARNED.md"
    lessons_text: str | None = None
    lessons_count = 0
    if lessons_path.exists() and not policy.is_denied_path(lessons_path.resolve(strict=False)):
        full_lessons = (
            lessons_path.read_text(encoding="utf-8", errors="replace")
            if lessons_path.stat().st_size <= max_bytes
            else ""
        )
        lessons_count = _count_lessons(full_lessons)
        lessons_text = _read_bounded_doc(lessons_path, 2500, max_bytes)

    agents_status = "OK" if agents_text is not None else "Chưa có"
    graph_status = f"OK ({len(nodes)} nodes, {len(links)} edges)" if nodes else "Chưa khởi tạo"
    receipt = f"[SYNCED] AGENTS.md: {agents_status} | Graphify: {graph_status} | Lessons: {lessons_count} quy tắc"

    sections = [receipt, f"Workspace: {root}"]

    if nodes:
        deg: Counter[str] = Counter()
        for link in links:
            deg[str(link["source"])] += 1
            deg[str(link["target"])] += 1
        by_id = {str(n["id"]): n for n in nodes}
        top_ids = [nid for nid, _ in deg.most_common(10)]
        if not top_ids:
            top_ids = [str(n["id"]) for n in nodes[:10]]
        god_lines = [
            f"  {idx}. {by_id[nid].get('label', nid)} ({deg[nid]} edges) — {by_id[nid].get('source_file') or 'n/a'}"
            for idx, nid in enumerate(top_ids, start=1)
            if nid in by_id
        ]
        comm_counts: Counter[str] = Counter(
            str(n.get("community_name") or f"Community {n.get('community', '0')}")
            for n in nodes
        )
        comm_lines = [
            f"  - {cname}: {cnt} nodes"
            for cname, cnt in comm_counts.most_common(12)
        ]
        sections.append("## Sanitized Graphify Hubs (God Nodes)\n" + "\n".join(god_lines))
        sections.append("## Communities\n" + "\n".join(comm_lines))

    if agents_text:
        sections.append("## AGENTS.md (Excerpt)\n" + agents_text)

    if lessons_text:
        sections.append("## 00_BIBLE/LESSONS_LEARNED.md (Excerpt)\n" + lessons_text)

    policy.audit("workspace_brief", f"root={root} nodes={len(nodes)} lessons={lessons_count}")
    return policy.truncate("\n\n".join(sections))


def query_knowledge_graph(
    policy: SandboxPolicy,
    query: str,
    *,
    root_path: str = ".",
    mode: str = "bfs",
    max_depth: int = 2,
    max_nodes: int = 25,
) -> str:
    """Search sanitized graphify-out/graph.json and traverse via BFS or DFS."""
    policy.check_tool("graph_query")
    if not query.strip():
        raise ValueError("query must not be empty.")
    mode_norm = mode.strip().lower()
    if mode_norm not in {"bfs", "dfs"}:
        raise ValueError("mode must be 'bfs' or 'dfs'.")

    max_depth = max(0, min(int(max_depth), 4))
    max_nodes = max(1, min(int(max_nodes), 50))

    root, nodes, links = load_sanitized_graph(policy, root_path)
    if not nodes:
        return "No graphify-out/graph.json found (or graph is empty). Run graph_rebuild first."

    tokens = _tokenize_query(query)
    scored = [
        (score, node)
        for node in nodes
        if (score := _score_node(node, query, tokens)) > 0
    ]
    scored.sort(key=lambda item: (-item[0], str(item[1].get("id", ""))))
    if not scored:
        policy.audit("graph_query", f"root={root} query={query!r} hits=0")
        return f"No nodes matched query {query!r} in graphify-out/graph.json."

    by_id = {str(n["id"]): n for n in nodes}
    adj = _build_adjacency(links)
    seed_ids = [str(n["id"]) for _, n in scored[:5]]

    visited: list[str] = []
    seen: set[str] = set()

    if mode_norm == "bfs":
        q: deque[tuple[str, int]] = deque((sid, 0) for sid in seed_ids)
        while q and len(visited) < max_nodes:
            curr, depth = q.popleft()
            if curr in seen:
                continue
            seen.add(curr)
            visited.append(curr)
            if depth < max_depth:
                for nxt, _ in adj.get(curr, []):
                    if nxt not in seen:
                        q.append((nxt, depth + 1))
    else:
        stack: list[tuple[str, int]] = [(sid, 0) for sid in reversed(seed_ids)]
        while stack and len(visited) < max_nodes:
            curr, depth = stack.pop()
            if curr in seen:
                continue
            seen.add(curr)
            visited.append(curr)
            if depth < max_depth:
                for nxt, _ in reversed(adj.get(curr, [])):
                    if nxt not in seen:
                        stack.append((nxt, depth + 1))

    visited_set = set(visited)
    node_lines = [_format_node_line(by_id[nid]) for nid in visited if nid in by_id]

    edge_lines: list[str] = []
    seen_edges: set[tuple[str, str, str]] = set()
    for link in links:
        u = str(link["source"])
        v = str(link["target"])
        rel = str(link.get("relation", "related_to"))
        if u in visited_set and v in visited_set:
            key = (u, v, rel)
            if key in seen_edges:
                continue
            seen_edges.add(key)
            conf = link.get("confidence", "EXTRACTED")
            cscore = link.get("confidence_score")
            badge = f"{conf} {cscore}" if cscore is not None else str(conf)
            edge_lines.append(
                f"- {by_id[u].get('label', u)} --{rel} [{badge}]--> {by_id[v].get('label', v)}"
            )

    out = [
        f"Graph query ({mode_norm.upper()}, depth={max_depth}): {query!r} — {len(visited)} nodes, {len(edge_lines)} edges",
        "## Nodes\n" + "\n".join(node_lines),
    ]
    if edge_lines:
        out.append("## Relationships\n" + "\n".join(edge_lines[:80]))

    policy.audit("graph_query", f"root={root} mode={mode_norm} query={query!r} nodes={len(visited)}")
    return policy.truncate("\n\n".join(out))


def _best_node_match(nodes: list[dict[str, Any]], term: str) -> dict[str, Any] | None:
    tokens = _tokenize_query(term)
    best_score = 0.0
    best_node: dict[str, Any] | None = None
    for node in nodes:
        s = _score_node(node, term, tokens)
        if s > best_score:
            best_score = s
            best_node = node
    return best_node


def trace_graph_path(
    policy: SandboxPolicy,
    source: str,
    *,
    target: str = "",
    root_path: str = ".",
) -> str:
    """Compute shortest path between source & target, or explain source node when target is empty."""
    policy.check_tool("graph_path")
    if not source.strip():
        raise ValueError("source must not be empty.")

    root, nodes, links = load_sanitized_graph(policy, root_path)
    if not nodes:
        return "No graphify-out/graph.json found (or graph is empty). Run graph_rebuild first."

    by_id = {str(n["id"]): n for n in nodes}
    adj = _build_adjacency(links)

    src_node = _best_node_match(nodes, source)
    if src_node is None:
        return f"No node matched source {source!r}."
    src_id = str(src_node["id"])

    # Explain mode (target empty)
    if not target.strip():
        neighbors = adj.get(src_id, [])
        neighbors_sorted = sorted(
            neighbors,
            key=lambda item: float(item[1].get("confidence_score", item[1].get("weight", 1.0))),
            reverse=True,
        )[:20]
        n_lines = [
            f"- --{link.get('relation', 'related_to')} [{link.get('confidence', 'EXTRACTED')}]--> "
            f"{by_id[nbr].get('label', nbr)} (`{nbr}`, {by_id[nbr].get('source_file') or 'n/a'})"
            for nbr, link in neighbors_sorted
            if nbr in by_id
        ]
        body = [
            "## Node Explanation",
            _format_node_line(src_node),
            f"## Direct Neighbors ({len(neighbors)} total, showing {len(n_lines)})",
            "\n".join(n_lines) if n_lines else "(none)",
        ]
        policy.audit("graph_path", f"root={root} explain={src_id}")
        return policy.truncate("\n\n".join(body))

    # Shortest path BFS
    dst_node = _best_node_match(nodes, target)
    if dst_node is None:
        return f"No node matched target {target!r}."
    dst_id = str(dst_node["id"])

    if src_id == dst_id:
        return f"Source and target resolved to the same node:\n{_format_node_line(src_node)}"

    q: deque[str] = deque([src_id])
    parent: dict[str, tuple[str, dict[str, Any]] | None] = {src_id: None}
    while q:
        curr = q.popleft()
        if curr == dst_id:
            break
        for nbr, link in adj.get(curr, []):
            if nbr not in parent:
                parent[nbr] = (curr, link)
                q.append(nbr)

    if dst_id not in parent:
        policy.audit("graph_path", f"root={root} src={src_id} dst={dst_id} found=false")
        return f"No path found between '{src_node.get('label', src_id)}' and '{dst_node.get('label', dst_id)}'."

    hops: list[tuple[str, str, dict[str, Any]]] = []
    cur = dst_id
    while parent[cur] is not None:
        prev, link = parent[cur]  # type: ignore[misc]
        hops.append((prev, cur, link))
        cur = prev
    hops.reverse()

    hop_lines = [
        f"{idx}. {by_id[u].get('label', u)} --{link.get('relation', 'related_to')} "
        f"[{link.get('confidence', 'EXTRACTED')}]--> {by_id[v].get('label', v)} "
        f"({link.get('source_file') or by_id[v].get('source_file') or 'n/a'})"
        for idx, (u, v, link) in enumerate(hops, start=1)
    ]
    policy.audit("graph_path", f"root={root} src={src_id} dst={dst_id} hops={len(hops)}")
    return policy.truncate(
        f"Shortest path ({len(hops)} hops): {src_node.get('label', src_id)} -> {dst_node.get('label', dst_id)}\n\n"
        + "\n".join(hop_lines)
    )


def rebuild_knowledge_graph(
    policy: SandboxPolicy,
    *,
    root_path: str = ".",
    force: bool = False,
) -> str:
    """Delegate AST incremental rebuild to installed `graphify update <root>` with sanitized env."""
    policy.check_tool("graph_rebuild")
    root, _ = policy.validate_knowledge_dir(root_path)

    if importlib.util.find_spec("graphify") is None:
        policy.audit("graph_rebuild", f"BLOCKED: graphifyy not installed root={root}")
        raise RuntimeError(
            "The 'graphifyy' package is not installed in this Python environment. "
            "Install it with: pip install 'graphifyy>=0.9.0'"
        )

    cmd = [sys.executable, "-m", "graphify", "update", str(root)]
    if force:
        cmd.append("--force")

    policy.audit("graph_rebuild", f"root={root} force={force}")
    try:
        completed = subprocess.run(
            cmd,
            cwd=str(root),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=REBUILD_TIMEOUT_SEC,
            env=_sanitized_host_env(),
        )
    except subprocess.TimeoutExpired:
        return f"graph_rebuild exceeded timeout ({REBUILD_TIMEOUT_SEC}s) and was terminated."

    if completed.returncode != 0:
        err = (completed.stderr or completed.stdout).strip()
        return policy.truncate(f"graphify update failed (exit {completed.returncode}):\n{err}")

    _, nodes, links = load_sanitized_graph(policy, root_path)
    summary = (completed.stdout or "").strip()
    return policy.truncate(
        f"Graphify rebuild succeeded for {root}.\n"
        f"Sanitized graph view: {len(nodes)} nodes, {len(links)} edges.\n"
        + (f"\n--- graphify output ---\n{summary}" if summary else "")
    )
