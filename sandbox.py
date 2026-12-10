"""Hot-reloading workspace sandbox policy, path containment, and audit logging."""

from __future__ import annotations

import fnmatch
import json
import logging
import os
from pathlib import Path
from typing import Any

ALWAYS_DENIED_PATTERNS = (
    ".env",
    ".env.*",
    ".git",
    "*.pem",
    "*.key",
    "*.pfx",
    "id_rsa*",
    "id_ed25519*",
    ".ssh",
    ".aws",
    "secrets*",
)
KNOWLEDGE_DIR_NAME = "graphify-out"


def _is_forbidden_allowed_root(path: Path) -> bool:
    """Refuse filesystem roots (/, C:\\) and bare user home directory as allowed_dirs."""
    resolved = path.resolve()
    if resolved == resolved.parent:
        return True
    try:
        if resolved == Path.home().resolve():
            return True
    except RuntimeError:
        pass
    return False


def _sanitize_audit_text(text: str, max_len: int = 400) -> str:
    cleaned = text.replace("\r", " ").replace("\n", " ").strip()
    if len(cleaned) > max_len:
        return cleaned[:max_len] + "..."
    return cleaned


class SandboxPolicy:
    """Enforces allowed_dirs, denied_patterns, tool toggles, and audit logging with hot-reload."""

    def __init__(
        self,
        policy_path: str | Path = "policy.json",
        *,
        data_dir: str | Path | None = None,
    ) -> None:
        self.policy_path = Path(policy_path).expanduser().resolve()
        self.data_dir = (
            Path(data_dir).expanduser().resolve()
            if data_dir is not None
            else (self.policy_path.parent / "data").resolve()
        )
        self._mtime: float = -1.0
        self._data: dict[str, Any] = {}
        self._allowed_dirs: list[Path] = []
        self._audit_log_path: Path = (self.policy_path.parent / "mcp_audit.log").resolve()
        self._logger = logging.getLogger(f"mcp.audit.{id(self)}")
        self._logger.propagate = False
        self._logger.setLevel(logging.INFO)
        self._handler: logging.FileHandler | None = None
        self._load_if_changed(force=True)

    def close(self) -> None:
        if self._handler is not None:
            self._logger.removeHandler(self._handler)
            self._handler.close()
            self._handler = None

    def _configure_audit_handler(self, log_path: Path) -> None:
        if self._handler is not None and Path(self._handler.baseFilename).resolve() == log_path:
            return
        self.close()
        log_path.parent.mkdir(parents=True, exist_ok=True)
        handler = logging.FileHandler(log_path, encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s | %(levelname)s | %(message)s"))
        self._logger.addHandler(handler)
        self._handler = handler

    def _load_if_changed(self, force: bool = False) -> None:
        if not self.policy_path.exists():
            raise FileNotFoundError(f"Policy file not found: {self.policy_path}")

        stat = self.policy_path.stat()
        mtime = stat.st_mtime_ns
        if not force and mtime == self._mtime:
            return

        raw_text = self.policy_path.read_text(encoding="utf-8")
        data = json.loads(raw_text)
        if not isinstance(data, dict):
            raise ValueError("policy.json root must be a JSON object.")

        raw_dirs = data.get("allowed_dirs", [])
        if not isinstance(raw_dirs, list):
            raise ValueError("'allowed_dirs' in policy.json must be a list of paths.")

        resolved_dirs: list[Path] = []
        for entry in raw_dirs:
            p = Path(str(entry)).expanduser().resolve()
            if _is_forbidden_allowed_root(p):
                raise PermissionError(
                    f"Refusing overly broad root in allowed_dirs: {p}"
                )
            resolved_dirs.append(p)

        log_file_cfg = str(data.get("audit_log_file", "mcp_audit.log")).strip() or "mcp_audit.log"
        log_path = Path(log_file_cfg).expanduser()
        if not log_path.is_absolute():
            log_path = (self.policy_path.parent / log_path).resolve()
        else:
            log_path = log_path.resolve()

        self._data = data
        self._allowed_dirs = resolved_dirs
        self._audit_log_path = log_path
        self._mtime = mtime
        self._configure_audit_handler(log_path)

    @property
    def data(self) -> dict[str, Any]:
        self._load_if_changed()
        return self._data

    @property
    def allowed_dirs(self) -> list[Path]:
        self._load_if_changed()
        return list(self._allowed_dirs)

    @property
    def audit_log_path(self) -> Path:
        self._load_if_changed()
        return self._audit_log_path

    def audit(self, tool_name: str, detail: str) -> None:
        self._load_if_changed()
        self._logger.info("tool=%s | %s", tool_name, _sanitize_audit_text(detail))

    def check_tool(self, tool_name: str) -> None:
        enabled = self.data.get("enabled_tools", [])
        if tool_name not in enabled:
            self.audit(tool_name, "BLOCKED: tool disabled in policy.json")
            raise PermissionError(f"Tool '{tool_name}' is disabled in policy.json.")

    def is_ignored_dir(self, name: str) -> bool:
        ignored = {str(d).lower() for d in self.data.get("ignored_dirs", [])}
        ignored.add(KNOWLEDGE_DIR_NAME)
        return name.lower() in ignored

    def _is_self_protected(self, target: Path) -> bool:
        try:
            resolved = target.resolve(strict=False)
        except OSError:
            return True

        if resolved == self.policy_path or resolved == self._audit_log_path:
            return True
        if resolved == self.data_dir or resolved.is_relative_to(self.data_dir):
            return True
        return False

    def _is_knowledge_path(self, target: Path) -> bool:
        return any(part.lower() == KNOWLEDGE_DIR_NAME for part in target.parts)

    def is_denied_path(self, target: Path, *, allow_knowledge_dir: bool = False) -> bool:
        if self._is_self_protected(target):
            return True
        if not allow_knowledge_dir and self._is_knowledge_path(target):
            return True

        configured = [str(p).lower() for p in self.data.get("denied_patterns", [])]
        patterns = list(dict.fromkeys([*ALWAYS_DENIED_PATTERNS, *configured]))
        normalized_full = target.as_posix().lower()
        name_lower = target.name.lower()
        parts_lower = [part.lower() for part in target.parts]

        for pat in patterns:
            if "/" in pat:
                if (
                    normalized_full.endswith("/" + pat)
                    or f"/{pat}/" in normalized_full
                    or fnmatch.fnmatch(normalized_full, pat)
                    or fnmatch.fnmatch(normalized_full, f"*/{pat}")
                    or fnmatch.fnmatch(normalized_full, f"*/{pat}/*")
                ):
                    return True
            else:
                if fnmatch.fnmatch(name_lower, pat):
                    return True
                if any(fnmatch.fnmatch(part, pat) for part in parts_lower):
                    return True
        return False

    def _is_inside_allowed(self, resolved: Path) -> bool:
        return any(resolved.is_relative_to(root) for root in self._allowed_dirs)

    def _resolve_raw(self, raw_path: str) -> Path:
        if "\x00" in raw_path:
            raise PermissionError("Path contains NUL byte.")
        stripped = raw_path.strip()
        if not stripped:
            raise ValueError("Path must not be empty.")
        expanded = Path(stripped).expanduser()
        if expanded.is_absolute():
            return expanded
        return self._allowed_dirs[0] / expanded

    def validate_path(
        self,
        raw_path: str,
        *,
        must_exist: bool = True,
        allow_knowledge_dir: bool = False,
    ) -> Path:
        self._load_if_changed()
        if not self._allowed_dirs:
            raise PermissionError("No 'allowed_dirs' configured in policy.json.")

        candidate = self._resolve_raw(raw_path)

        # Check symlink containment on target and every existing ancestor before resolving non-existent tails
        if not must_exist:
            if candidate.is_symlink():
                raise PermissionError("Refusing to write through a symbolic link.")
            probe = candidate
            while not probe.exists() and probe != probe.parent:
                probe = probe.parent
            resolved_ancestor = probe.resolve(strict=False)
            if not self._is_inside_allowed(resolved_ancestor):
                raise PermissionError(
                    f"Access denied outside allowed_dirs (parent escape): {resolved_ancestor}"
                )

        target = candidate.resolve(strict=False)
        if not self._is_inside_allowed(target):
            raise PermissionError(f"Access denied outside allowed_dirs: {target}")

        if not allow_knowledge_dir and self._is_knowledge_path(target):
            raise PermissionError(
                "Direct file access to 'graphify-out/' is disabled. "
                "Use workspace_brief, graph_query, graph_path, or graph_rebuild instead."
            )

        if self.is_denied_path(target, allow_knowledge_dir=allow_knowledge_dir):
            raise PermissionError(f"Path matches denied_patterns or protected files: {target.name}")

        if must_exist and not target.exists():
            raise FileNotFoundError(f"Path does not exist: {target}")

        return target

    def validate_knowledge_dir(self, root_path: str = ".") -> tuple[Path, Path]:
        """Dedicated gateway for knowledge.py to safely access <root>/graphify-out/."""
        root = self.validate_path(root_path, must_exist=True)
        if not root.is_dir():
            raise NotADirectoryError(f"Not a directory: {root}")

        gdir_raw = root / KNOWLEDGE_DIR_NAME
        if gdir_raw.is_symlink():
            raise PermissionError("Symlinked 'graphify-out/' directory is not allowed.")
        gdir_resolved = gdir_raw.resolve(strict=False)
        if not gdir_resolved.is_relative_to(root) or not self._is_inside_allowed(gdir_resolved):
            raise PermissionError("graphify-out/ resolves outside allowed workspace root.")
        return root, gdir_resolved

    def is_node_source_allowed(self, root: Path, source_file: str | None) -> bool:
        """Return True iff a Graphify node's source_file is inside allowed_dirs and not denied."""
        if not source_file:
            return True
        if "\x00" in source_file:
            return False
        raw = Path(source_file.replace("\\", os.sep))
        candidate = raw if raw.is_absolute() else (root / raw)
        try:
            resolved = candidate.resolve(strict=False)
        except OSError:
            return False
        if not self._is_inside_allowed(resolved):
            return False
        if self.is_denied_path(resolved, allow_knowledge_dir=False):
            return False
        return True

    def find_workspace_root_for(self, target: Path) -> Path:
        self._load_if_changed()
        resolved = target.resolve(strict=False)
        for root in self._allowed_dirs:
            if resolved.is_relative_to(root):
                return root
        raise PermissionError(f"Path is not inside any allowed_dirs: {resolved}")

    def truncate(self, text: str) -> str:
        limit = int(self.data.get("max_output_chars", 20000))
        if len(text) <= limit:
            return text
        return f"{text[:limit]}\n\n... [Truncated, total {len(text)} chars]"
