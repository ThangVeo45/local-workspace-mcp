"""Configuration loading and validation for Local Workspace Remote MCP Server."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping
from urllib.parse import urlparse

from dotenv import load_dotenv

LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
DEFAULT_CORS_ORIGINS = (
    "https://gemini.google.com",
    "https://chatgpt.com",
    "https://claude.ai",
)


def parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    val = raw.strip().lower()
    if val in {"1", "true", "yes", "on"}:
        return True
    if val in {"0", "false", "no", "off"}:
        return False
    raise RuntimeError(f"Invalid boolean value: {raw!r}")


def validate_redirect_uri(uri: str) -> str:
    """Validate OAuth redirect URI (https:// or loopback http://localhost / 127.0.0.1 / [::1])."""
    cleaned = uri.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid redirect_uri: {uri!r}")
    parsed = urlparse(cleaned)
    if parsed.fragment:
        raise ValueError("redirect_uri must not contain a fragment")
    if parsed.scheme == "https" and parsed.netloc:
        return cleaned
    if parsed.scheme == "http" and parsed.hostname in {"localhost", "127.0.0.1", "::1"}:
        return cleaned
    raise ValueError(
        f"redirect_uri must use https:// or loopback http:// (localhost/127.0.0.1): {uri!r}"
    )


@dataclass(frozen=True)
class Settings:
    secret_key: str
    host: str
    port: int
    public_url: str | None
    policy_file: Path
    data_dir: Path
    cors_origins: tuple[str, ...]
    allow_static_bearer: bool
    oauth_allow_dcr: bool
    oauth_client_id: str | None
    oauth_client_secret: str | None
    oauth_redirect_uris: tuple[str, ...]
    stateless_http: bool
    exec_mode: str
    trust_cf_header: bool

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        load_dotenv_file: bool = True,
    ) -> "Settings":
        if environ is None:
            if load_dotenv_file:
                load_dotenv()
            env: Mapping[str, str] = os.environ
        else:
            env = environ

        secret_key = env.get("MCP_SECRET_KEY", "").strip()
        if len(secret_key) < 16:
            raise RuntimeError(
                "MCP_SECRET_KEY must be set and at least 16 characters long."
            )

        host = env.get("MCP_HOST", "127.0.0.1").strip() or "127.0.0.1"
        allow_non_loopback = parse_bool(env.get("MCP_ALLOW_NON_LOOPBACK"), False)
        if host.lower() not in LOOPBACK_HOSTS and not allow_non_loopback:
            raise RuntimeError(
                f"Refusing to bind non-loopback host {host!r} without MCP_ALLOW_NON_LOOPBACK=true."
            )

        port_raw = env.get("MCP_PORT", "8000").strip() or "8000"
        try:
            port = int(port_raw)
        except ValueError as exc:
            raise RuntimeError(f"Invalid MCP_PORT: {port_raw!r}") from exc
        if not (1 <= port <= 65535):
            raise RuntimeError(f"MCP_PORT out of range: {port}")

        public_url_raw = env.get("MCP_PUBLIC_URL", "").strip().rstrip("/")
        public_url: str | None = None
        if public_url_raw:
            parsed = urlparse(public_url_raw)
            if parsed.scheme not in {"http", "https"} or not parsed.netloc:
                raise RuntimeError(
                    f"MCP_PUBLIC_URL must be an absolute http(s) URL: {public_url_raw!r}"
                )
            public_url = public_url_raw

        policy_file = Path(env.get("MCP_POLICY_FILE", "policy.json").strip() or "policy.json")
        data_dir = Path(env.get("MCP_DATA_DIR", "data").strip() or "data")

        cors_raw = env.get("MCP_CORS_ORIGINS", "").strip()
        if cors_raw:
            cors_origins = tuple(o.strip() for o in cors_raw.split(",") if o.strip())
        else:
            cors_origins = DEFAULT_CORS_ORIGINS

        allow_static_bearer = parse_bool(env.get("MCP_ALLOW_STATIC_BEARER"), False)
        oauth_allow_dcr = parse_bool(env.get("MCP_OAUTH_ALLOW_DCR"), True)

        oauth_client_id = env.get("MCP_OAUTH_CLIENT_ID", "").strip() or None
        oauth_client_secret = env.get("MCP_OAUTH_CLIENT_SECRET", "").strip() or None
        redirect_raw = env.get("MCP_OAUTH_REDIRECT_URIS", "").strip()
        redirect_uris: list[str] = []
        if redirect_raw:
            for item in redirect_raw.split(","):
                item = item.strip()
                if item:
                    try:
                        redirect_uris.append(validate_redirect_uri(item))
                    except ValueError as exc:
                        raise RuntimeError(str(exc)) from exc

        if oauth_client_id and not redirect_uris:
            raise RuntimeError(
                "MCP_OAUTH_REDIRECT_URIS must be set whenever MCP_OAUTH_CLIENT_ID is configured."
            )

        stateless_http = parse_bool(env.get("MCP_STATELESS_HTTP"), True)
        trust_cf_header = parse_bool(env.get("MCP_TRUST_CF_HEADER"), False)

        default_exec_mode = "isolated" if sys.platform.startswith("linux") else "strict"
        exec_mode = (env.get("MCP_EXEC_MODE", "").strip().lower() or default_exec_mode)
        if exec_mode not in {"isolated", "strict"}:
            raise RuntimeError(
                f"Invalid MCP_EXEC_MODE {exec_mode!r}; expected 'isolated' or 'strict'."
            )

        return cls(
            secret_key=secret_key,
            host=host,
            port=port,
            public_url=public_url,
            policy_file=policy_file,
            data_dir=data_dir,
            cors_origins=cors_origins,
            allow_static_bearer=allow_static_bearer,
            oauth_allow_dcr=oauth_allow_dcr,
            oauth_client_id=oauth_client_id,
            oauth_client_secret=oauth_client_secret,
            oauth_redirect_uris=tuple(redirect_uris),
            stateless_http=stateless_http,
            exec_mode=exec_mode,
            trust_cf_header=trust_cf_header,
        )


def resolve_public_base_url(scope: Mapping[str, object], settings: Settings) -> str:
    """Resolve external public base URL (no trailing slash) honoring proxy headers."""
    if settings.public_url:
        return settings.public_url

    raw_headers = scope.get("headers", ())
    headers: dict[bytes, str] = {}
    if isinstance(raw_headers, (list, tuple)):
        for k, v in raw_headers:
            if isinstance(k, (bytes, bytearray)) and isinstance(v, (bytes, bytearray)):
                headers[bytes(k).lower()] = bytes(v).decode("latin-1").strip()

    proto = headers.get(b"x-forwarded-proto", "").split(",")[0].strip().lower()
    if proto not in {"http", "https"}:
        scheme = str(scope.get("scheme", "http")).lower()
        proto = scheme if scheme in {"http", "https"} else "http"

    host = headers.get(b"x-forwarded-host", "").split(",")[0].strip()
    if not host:
        host = headers.get(b"host", "").strip()
    if not host:
        host = f"{settings.host}:{settings.port}"

    return f"{proto}://{host}".rstrip("/")
