"""Command runner supporting strict mode (Windows/local dev) and bubblewrap isolated mode (Linux VPS)."""

from __future__ import annotations

import os
import shlex
import shutil
import signal
import subprocess
import sys
from pathlib import Path

from sandbox import KNOWLEDGE_DIR_NAME, SandboxPolicy

FORBIDDEN_INTERPRETERS = frozenset(
    {
        "python",
        "python3",
        "py",
        "node",
        "nodejs",
        "npm",
        "npx",
        "pytest",
        "cmd",
        "powershell",
        "pwsh",
        "bash",
        "sh",
        "zsh",
        "dash",
        "fish",
        "wsl",
        "perl",
        "ruby",
        "php",
        "lua",
        "cscript",
        "wscript",
        "mshta",
    }
)

DEFAULT_GIT_ALLOWED_SUBCOMMANDS = frozenset(
    {
        "status",
        "diff",
        "log",
        "show",
        "branch",
        "add",
        "commit",
        "checkout",
        "switch",
    }
)

GIT_DANGEROUS_FLAGS = frozenset(
    {
        "-C",
        "-c",
        "--git-dir",
        "--work-tree",
        "--exec-path",
        "--config-env",
        "--no-index",
        "--output",
        "-o",
        "-F",
        "--file",
        "-t",
        "--template",
        "--ext-diff",
        "--textconv",
        "--upload-pack",
        "--receive-pack",
        "--git-common-dir",
    }
)

GIT_NON_PATH_VALUE_FLAGS = frozenset(
    {
        "-m",
        "--message",
        "--author",
        "--date",
        "--grep",
        "-S",
        "-G",
        "-k",
        "-n",
        "--max-count",
        "--skip",
        "--since",
        "--until",
        "--format",
        "--pretty",
        "-U",
        "--unified",
    }
)

GIT_SAFE_GLOBAL_FLAGS = frozenset(
    {
        "--no-pager",
        "-P",
        "--paginate",
        "-p",
        "--literal-pathspecs",
        "--glob-pathspecs",
        "--noglob-pathspecs",
        "--icase-pathspecs",
        "--no-optional-locks",
    }
)

BWRAP_SKIP_MASK_DIRS = frozenset(
    {"node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next"}
)

BWRAP_SENSITIVE_GIT_FILES = frozenset(
    {"config", "credentials", ".git-credentials", "netrc", ".netrc"}
)

BWRAP_ETC_ENTRIES = (
    "/etc/resolv.conf",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/alternatives",
    "/etc/passwd",
    "/etc/group",
    "/etc/nsswitch.conf",
    "/etc/hosts",
)


def _normalize_bin_name(raw_token: str) -> str:
    name = Path(raw_token).name.lower()
    for suffix in (".exe", ".cmd", ".bat", ".com"):
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def _sanitized_host_env() -> dict[str, str]:
    """Strip MCP_* secrets from child process environments."""
    return {k: v for k, v in os.environ.items() if not k.upper().startswith("MCP_")}


def _is_git_dangerous_flag(arg: str) -> bool:
    if arg in GIT_DANGEROUS_FLAGS:
        return True
    for flag in GIT_DANGEROUS_FLAGS:
        if flag.startswith("--") and arg.startswith(flag + "="):
            return True
    # Attached short flags: -C/path, -cfoo=bar, -ofile, -F/etc/passwd, -t/etc/passwd
    if len(arg) > 2 and arg[:2] in {"-C", "-c", "-o", "-F", "-t"}:
        return True
    return False


def _strip_matching_outer_quotes(token: str) -> str:
    if len(token) >= 2 and token[0] == token[-1] and token[0] in {'"', "'"}:
        return token[1:-1]
    return token


def _check_git_positional_arg(arg: str) -> None:
    if arg.startswith(("/", "\\", "~")):
        raise PermissionError(f"Absolute or home path argument not allowed in strict git: {arg!r}")
    if len(arg) >= 2 and arg[1] == ":" and arg[0].isalpha():
        raise PermissionError(f"Drive-prefixed path argument not allowed in strict git: {arg!r}")
    normalized = arg.replace("\\", "/")
    if ".." in normalized.split("/"):
        raise PermissionError(f"Parent traversal '..' not allowed in strict git argument: {arg!r}")


def validate_strict_command(command: str, policy: SandboxPolicy) -> list[str]:
    """Validate and prepare argv for strict mode (shell=False, allowlist, git hardening)."""
    is_windows = os.name == "nt"
    parts = shlex.split(command, posix=not is_windows)
    if not parts:
        raise ValueError("Command must not be empty.")
    if is_windows:
        parts = [_strip_matching_outer_quotes(p) for p in parts]

    bin_name = _normalize_bin_name(parts[0])
    if bin_name in FORBIDDEN_INTERPRETERS:
        raise PermissionError(
            f"Interpreter/runner '{bin_name}' is forbidden in strict mode."
        )

    allowed_cmds = {str(c).lower() for c in policy.data.get("allowed_commands", ["git"])}
    if bin_name not in allowed_cmds:
        raise PermissionError(f"Command '{bin_name}' is not in allowed_commands.")

    resolved_bin = shutil.which(parts[0])
    if not resolved_bin:
        raise FileNotFoundError(
            f"Executable '{parts[0]}' not found in PATH (Windows cmd.exe builtins like 'dir' are not supported)."
        )

    args = parts[1:]
    if bin_name == "git":
        subcommand: str | None = None
        seen_double_dash = False
        expect_non_path_value = False
        for idx, arg in enumerate(args):
            if expect_non_path_value:
                expect_non_path_value = False
                continue
            if seen_double_dash:
                _check_git_positional_arg(arg)
                continue
            if arg == "--":
                seen_double_dash = True
                continue
            if _is_git_dangerous_flag(arg):
                raise PermissionError(f"Dangerous git flag blocked in strict mode: {arg!r}")
            if subcommand is None:
                if arg in GIT_SAFE_GLOBAL_FLAGS:
                    continue
                if arg.startswith("-"):
                    raise PermissionError(f"Disallowed git global flag in strict mode: {arg!r}")
                subcommand = arg.lower()
            else:
                if arg in GIT_NON_PATH_VALUE_FLAGS:
                    expect_non_path_value = True
                    continue
                if not arg.startswith("-"):
                    _check_git_positional_arg(arg)

        if not subcommand:
            raise PermissionError("git command must specify an allowed subcommand.")

        allowed_subs_map = policy.data.get("allowed_subcommands", {})
        allowed_subs = {
            str(s).lower()
            for s in allowed_subs_map.get("git", DEFAULT_GIT_ALLOWED_SUBCOMMANDS)
        }
        if subcommand not in allowed_subs:
            raise PermissionError(
                f"git subcommand '{subcommand}' is not in allowed_subcommands."
            )

        # Inject core.hooksPath=<devnull> so pre-existing repo hooks cannot execute code
        return [resolved_bin, "-c", f"core.hooksPath={os.devnull}", *args]

    # Generic checks for any other explicitly allowed command in strict mode
    allowed_subs_map = policy.data.get("allowed_subcommands", {})
    if bin_name in allowed_subs_map:
        allowed_subs = {str(s).lower() for s in allowed_subs_map[bin_name]}
        if not args or args[0].lower() not in allowed_subs:
            raise PermissionError(
                f"Subcommand for '{bin_name}' is not in allowed_subcommands."
            )

    denied_subs = {
        str(s).lower()
        for s in policy.data.get("denied_subcommands", {}).get(bin_name, [])
    }
    if args and args[0].lower() in denied_subs:
        raise PermissionError(f"Subcommand '{bin_name} {args[0]}' is denied.")

    denied_flags = {
        str(f) for f in policy.data.get("denied_flags", {}).get(bin_name, [])
    }
    for arg in args:
        if arg in denied_flags or any(
            f.startswith("--") and arg.startswith(f + "=") for f in denied_flags
        ):
            raise PermissionError(f"Flag '{arg}' is denied for '{bin_name}'.")

    return [resolved_bin, *args]


def _is_inside_git_dir(path: Path, workspace_root: Path) -> bool:
    try:
        rel_parts = path.relative_to(workspace_root).parts
    except ValueError:
        rel_parts = path.parts
    return any(p.lower() == ".git" for p in rel_parts)


def collect_masked_files(workspace_root: Path, policy: SandboxPolicy, max_masks: int = 200) -> list[Path]:
    """Find files inside workspace matching denied_patterns so bwrap can mask them with /dev/null.

    Note: Inside .git/, only credential/config files are masked (leaving HEAD/index/refs intact
    so `git status/diff/log/commit` work normally inside the isolated VPS sandbox), while `.git/hooks`
    is separately masked via `--tmpfs` in `collect_masked_git_hook_dirs()`.
    """
    masked: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(workspace_root):
        current = Path(dirpath)
        in_git = _is_inside_git_dir(current, workspace_root)
        pruned: list[str] = []
        for d in dirnames:
            d_lower = d.lower()
            if d_lower in BWRAP_SKIP_MASK_DIRS or d_lower == KNOWLEDGE_DIR_NAME:
                continue
            if current.name.lower() == ".git" and d_lower in {"objects", "logs", "refs", "info", "hooks"}:
                continue
            pruned.append(d)
        dirnames[:] = pruned

        for fname in filenames:
            fpath = current / fname
            if fpath.is_symlink():
                continue
            if in_git:
                if fname.lower() in BWRAP_SENSITIVE_GIT_FILES:
                    masked.append(fpath)
            elif policy.is_denied_path(fpath, allow_knowledge_dir=False):
                masked.append(fpath)
            if len(masked) >= max_masks:
                return masked
    return masked


def collect_masked_git_hook_dirs(workspace_root: Path, max_dirs: int = 50) -> list[Path]:
    """Find .git/hooks directories inside workspace so bwrap can overlay an empty --tmpfs on them."""
    hook_dirs: list[Path] = []
    for dirpath, dirnames, _ in os.walk(workspace_root):
        current = Path(dirpath)
        if current.name.lower() == ".git":
            hooks = current / "hooks"
            if hooks.is_dir() and not hooks.is_symlink():
                hook_dirs.append(hooks)
                if len(hook_dirs) >= max_dirs:
                    return hook_dirs
            dirnames[:] = []
            continue
        dirnames[:] = [
            d
            for d in dirnames
            if d.lower() not in BWRAP_SKIP_MASK_DIRS and d.lower() != KNOWLEDGE_DIR_NAME
        ]
    return hook_dirs


def _append_bwrap_sys_dirs(
    argv: list[str],
    *,
    existing_paths: set[str] | None = None,
) -> None:
    """Mount or symlink /bin, /lib, /lib64, /sbin so dynamically linked binaries find ld-linux."""
    def _exists(p: str) -> bool:
        if existing_paths is not None:
            return p in existing_paths
        return os.path.exists(p)

    def _is_symlink(p: str) -> bool:
        if existing_paths is not None:
            return False
        return os.path.islink(p)

    for sys_dir in ("/bin", "/lib", "/lib64", "/sbin"):
        if _exists(sys_dir):
            if _is_symlink(sys_dir):
                target = os.readlink(sys_dir)
                argv.extend(["--symlink", target, sys_dir])
            else:
                argv.extend(["--ro-bind", sys_dir, sys_dir])


def build_bwrap_argv(
    command_parts: list[str],
    *,
    workspace_root: Path,
    cwd: Path,
    policy: SandboxPolicy,
    bwrap_bin: str = "/usr/bin/bwrap",
    existing_paths: set[str] | None = None,
) -> list[str]:
    """Build bubblewrap argv isolating execution to workspace_root with masked secrets."""
    def _exists(p: str) -> bool:
        if existing_paths is not None:
            return p in existing_paths
        return os.path.exists(p)

    argv: list[str] = [bwrap_bin, "--ro-bind", "/usr", "/usr"]
    _append_bwrap_sys_dirs(argv, existing_paths=existing_paths)

    for etc_entry in BWRAP_ETC_ENTRIES:
        if _exists(etc_entry):
            argv.extend(["--ro-bind", etc_entry, etc_entry])

    root_str = workspace_root.as_posix()
    cwd_str = cwd.as_posix()
    home_str = (workspace_root / ".home").as_posix()

    argv.extend(
        [
            "--bind",
            root_str,
            root_str,
            "--tmpfs",
            "/tmp",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--unshare-all",
            "--die-with-parent",
            "--new-session",
        ]
    )

    if bool(policy.data.get("isolated_network", False)):
        argv.append("--share-net")

    # Mask graphify-out directory and any .git/hooks directories inside workspace
    gdir = workspace_root / KNOWLEDGE_DIR_NAME
    if gdir.exists():
        argv.extend(["--tmpfs", gdir.as_posix()])

    for hooks_dir in collect_masked_git_hook_dirs(workspace_root):
        argv.extend(["--tmpfs", hooks_dir.as_posix()])

    # Overlay /dev/null onto any denied file (e.g., project .env, *.key, .git/config)
    for secret_file in collect_masked_files(workspace_root, policy):
        argv.extend(["--ro-bind", "/dev/null", secret_file.as_posix()])

    argv.extend(
        [
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/local/bin:/usr/bin:/bin",
            "--setenv",
            "HOME",
            home_str,
            "--setenv",
            "LANG",
            "C.UTF-8",
            "--setenv",
            "TERM",
            "dumb",
            "--chdir",
            cwd_str,
            "--",
            *command_parts,
        ]
    )
    return argv


def probe_bwrap() -> tuple[bool, str]:
    """Verify bubblewrap is installed and unprivileged user namespaces work (fail-closed)."""
    if not sys.platform.startswith("linux"):
        return False, "Isolated bubblewrap mode is only available on Linux."
    bwrap = shutil.which("bwrap")
    if not bwrap:
        return False, "bubblewrap ('bwrap') is not installed. Run: sudo apt install -y bubblewrap"
    try:
        probe_argv: list[str] = [bwrap, "--ro-bind", "/usr", "/usr"]
        _append_bwrap_sys_dirs(probe_argv)
        probe_argv.extend(["--unshare-all", "--", "/usr/bin/true"])
        res = subprocess.run(
            probe_argv,
            capture_output=True,
            text=True,
            timeout=10,
            shell=False,
        )
    except Exception as exc:
        return False, f"bubblewrap probe failed: {exc}"
    if res.returncode != 0:
        err = (res.stderr or res.stdout).strip()
        return (
            False,
            f"bubblewrap probe failed ({err}). Ensure VPS is KVM (not OpenVZ/LXC) and "
            "AppArmor profile /etc/apparmor.d/bwrap is loaded (run deploy/install_ubuntu.sh).",
        )
    return True, bwrap


def _make_linux_preexec(cpu_limit_sec: int, nproc_limit: int = 128):
    """Apply safe CPU and NPROC limits inside the sandbox (intentionally avoids RLIMIT_AS for Node/V8)."""
    def _apply() -> None:
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (cpu_limit_sec, cpu_limit_sec + 5))
        try:
            soft, hard = resource.getrlimit(resource.RLIMIT_NPROC)
            target = min(nproc_limit, hard) if hard != resource.RLIM_INFINITY else nproc_limit
            resource.setrlimit(resource.RLIMIT_NPROC, (target, target))
        except (ValueError, OSError):
            pass

    return _apply


def run_workspace_command(
    command: str,
    cwd: Path,
    policy: SandboxPolicy,
    *,
    exec_mode: str,
) -> str:
    """Execute a command in strict or isolated mode with timeout and audit logging."""
    if not cwd.is_dir():
        raise NotADirectoryError(f"cwd is not a directory: {cwd}")

    if exec_mode == "strict":
        argv = validate_strict_command(command, policy)
        timeout = int(policy.data.get("command_timeout_sec", 30))
        policy.audit("run_command", f"mode=strict cwd={cwd} cmd={argv[0]} args={argv[1:]}")
        try:
            completed = subprocess.run(
                argv,
                cwd=str(cwd),
                shell=False,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=timeout,
                env=_sanitized_host_env(),
            )
        except subprocess.TimeoutExpired:
            return f"Command exceeded timeout ({timeout}s) and was terminated."
        except FileNotFoundError:
            return f"Executable not found: {argv[0]}"
        return _format_completed(completed, policy)

    if exec_mode == "isolated":
        ok, detail = probe_bwrap()
        if not ok:
            policy.audit("run_command", f"BLOCKED: bwrap unavailable ({detail})")
            raise RuntimeError(f"Isolated execution unavailable (fail-closed): {detail}")

        parts = shlex.split(command, posix=True)
        if not parts:
            raise ValueError("Command must not be empty.")

        denied_cmds = {str(c).lower() for c in policy.data.get("denied_commands", [])}
        if _normalize_bin_name(parts[0]) in denied_cmds:
            raise PermissionError(f"Command '{parts[0]}' is in denied_commands.")

        workspace_root = policy.find_workspace_root_for(cwd)
        (workspace_root / ".home").mkdir(parents=True, exist_ok=True)
        timeout = int(policy.data.get("isolated_timeout_sec", 120))
        bwrap_argv = build_bwrap_argv(
            parts,
            workspace_root=workspace_root,
            cwd=cwd,
            policy=policy,
            bwrap_bin=detail,
        )
        policy.audit("run_command", f"mode=isolated cwd={cwd} cmd={parts}")

        proc = subprocess.Popen(
            bwrap_argv,
            shell=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=True,
            preexec_fn=_make_linux_preexec(timeout),
        )
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                proc.kill()
            proc.communicate()
            return f"Command exceeded timeout ({timeout}s) and its process group was killed."

        completed = subprocess.CompletedProcess(
            args=parts, returncode=proc.returncode, stdout=stdout, stderr=stderr
        )
        return _format_completed(completed, policy)

    raise ValueError(f"Unknown exec_mode: {exec_mode!r}")


def _format_completed(completed: subprocess.CompletedProcess[str], policy: SandboxPolicy) -> str:
    output = [f"Exit code: {completed.returncode}"]
    if completed.stdout:
        output.append(f"--- STDOUT ---\n{completed.stdout.rstrip()}")
    if completed.stderr:
        output.append(f"--- STDERR ---\n{completed.stderr.rstrip()}")
    return policy.truncate("\n".join(output))
