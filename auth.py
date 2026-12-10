"""Built-in single-owner OAuth 2.1 + PKCE + DCR endpoints and raw ASGI auth wrapper."""

from __future__ import annotations

import base64
import hashlib
import hmac
import html
import json
import secrets
import time
from collections import deque
from dataclasses import dataclass
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit, urlunsplit

from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

from config import Settings, resolve_public_base_url, validate_redirect_uri
from oauth_store import OAuthClient, OAuthStore

CSRF_TTL_SEC = 600
MAX_PENDING_CSRF = 256
MAX_TRACKED_KEYS = 4096
DCR_LIMIT = 20
GLOBAL_DCR_LIMIT = 40
DCR_WINDOW_SEC = 3600
AUTH_FAIL_LIMIT = 5
GLOBAL_AUTH_FAIL_LIMIT = 20
AUTH_FAIL_WINDOW_SEC = 300


class SlidingWindowLimiter:
    """Bounded in-memory per-IP sliding window rate limiter."""

    def __init__(self, limit: int, window_sec: int, max_keys: int = MAX_TRACKED_KEYS) -> None:
        self.limit = limit
        self.window_sec = window_sec
        self.max_keys = max_keys
        self._hits: dict[str, deque[float]] = {}

    def _prune(self, key: str, now: float) -> deque[float]:
        if key not in self._hits and len(self._hits) >= self.max_keys:
            # Evict stale keys first, else oldest inserted key
            cutoff = now - self.window_sec
            stale = [k for k, dq in self._hits.items() if not dq or dq[-1] <= cutoff]
            for k in stale:
                self._hits.pop(k, None)
            if len(self._hits) >= self.max_keys:
                oldest_key = next(iter(self._hits))
                self._hits.pop(oldest_key, None)
        q = self._hits.setdefault(key, deque())
        cutoff = now - self.window_sec
        while q and q[0] <= cutoff:
            q.popleft()
        return q

    def is_limited(self, key: str) -> bool:
        now = time.monotonic()
        return len(self._prune(key, now)) >= self.limit

    def record(self, key: str) -> bool:
        """Record an event and return True if allowed, False if already over limit."""
        now = time.monotonic()
        q = self._prune(key, now)
        if len(q) >= self.limit:
            return False
        q.append(now)
        return True

    def reset(self, key: str) -> None:
        self._hits.pop(key, None)


@dataclass(frozen=True)
class PendingAuthRequest:
    client_id: str
    client_name: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    scope: str
    state: str | None
    resource: str | None
    expires_at: float


def compute_s256_challenge(code_verifier: str) -> str:
    digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _append_query_params(uri: str, params: dict[str, str]) -> str:
    parts = urlsplit(uri)
    existing = parse_qs(parts.query, keep_blank_values=True)
    merged: list[tuple[str, str]] = []
    for k, vals in existing.items():
        for v in vals:
            merged.append((k, v))
    for k, v in params.items():
        merged.append((k, v))
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(merged), ""))


def _client_ip(scope: Scope, *, trust_cf_header: bool = False) -> str:
    headers = {k.lower(): v for k, v in scope.get("headers", [])}
    if trust_cf_header:
        cf_ip = headers.get(b"cf-connecting-ip", b"").decode("latin-1", errors="ignore").strip()
        if cf_ip:
            return cf_ip
    xff = headers.get(b"x-forwarded-for", b"").decode("latin-1", errors="ignore").strip()
    if xff:
        # Use rightmost hop appended by local reverse tunnel/proxy so clients cannot spoof left entries
        hops = [h.strip() for h in xff.split(",") if h.strip()]
        if hops:
            return hops[-1]
    client = scope.get("client")
    if client and isinstance(client, (list, tuple)) and client[0]:
        return str(client[0])
    return "unknown"


def _parse_basic_auth(auth_header: str) -> tuple[str | None, str | None]:
    if not auth_header.lower().startswith("basic "):
        return None, None
    b64 = auth_header[6:].strip()
    try:
        decoded = base64.b64decode(b64).decode("utf-8")
    except Exception:
        return None, None
    if ":" not in decoded:
        return None, None
    cid, csec = decoded.split(":", 1)
    return cid, csec


def _render_consent_page(
    *,
    csrf_token: str,
    client_name: str,
    scope: str,
    resource: str | None,
    error_msg: str | None = None,
) -> str:
    safe_client = html.escape(client_name)
    safe_scope = html.escape(scope or "mcp:tools")
    safe_resource = html.escape(resource or "/mcp")
    safe_csrf = html.escape(csrf_token)
    error_html = (
        f'<div class="err">{html.escape(error_msg)}</div>' if error_msg else ""
    )
    return f"""<!DOCTYPE html>
<html lang="vi">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Cho phép kết nối MCP / Authorize MCP</title>
  <style>
    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0f1115; color: #e8eaed; margin: 0; padding: 24px;
      display: flex; align-items: center; justify-content: center; min-height: 100vh;
    }}
    .card {{
      background: #181c24; border: 1px solid #2b3140; border-radius: 14px;
      max-width: 440px; width: 100%; padding: 24px; box-shadow: 0 12px 32px rgba(0,0,0,.45);
    }}
    h1 {{ font-size: 1.2rem; margin: 0 0 8px; }}
    p {{ color: #aeb6c4; font-size: .92rem; line-height: 1.45; margin: 0 0 16px; }}
    .meta {{
      background: #11141a; border: 1px solid #252b38; border-radius: 8px;
      padding: 12px; font-size: .86rem; margin-bottom: 16px; word-break: break-word;
    }}
    .meta div {{ margin: 4px 0; }}
    .label {{ color: #8c96a8; }}
    label {{ display: block; font-size: .88rem; margin-bottom: 6px; }}
    input[type="password"] {{
      width: 100%; box-sizing: border-box; padding: 11px 12px; border-radius: 8px;
      border: 1px solid #394256; background: #0f1115; color: #fff; font-size: 1rem;
      margin-bottom: 16px;
    }}
    .actions {{ display: flex; gap: 10px; }}
    button {{
      flex: 1; padding: 11px 14px; border-radius: 8px; border: none;
      font-size: .95rem; font-weight: 600; cursor: pointer;
    }}
    .approve {{ background: #4c8dff; color: #fff; }}
    .deny {{ background: #2b3140; color: #d4dae3; }}
    .err {{
      background: #3d1820; border: 1px solid #8c2f3f; color: #ffb3be;
      padding: 10px 12px; border-radius: 8px; margin-bottom: 14px; font-size: .88rem;
    }}
  </style>
</head>
<body>
  <div class="card">
    <h1>Cho phép kết nối LocalWorkspaceMCP</h1>
    <p>Nhập mã khóa chủ (<code>MCP_SECRET_KEY</code>) để cấp quyền cho ứng dụng bên dưới kết nối vào workspace của bạn.</p>
    <div class="meta">
      <div><span class="label">Ứng dụng / Client:</span> <strong>{safe_client}</strong></div>
      <div><span class="label">Phạm vi / Scope:</span> <code>{safe_scope}</code></div>
      <div><span class="label">Tài nguyên / Resource:</span> <code>{safe_resource}</code></div>
    </div>
    {error_html}
    <form method="POST" action="/oauth/authorize">
      <input type="hidden" name="csrf_token" value="{safe_csrf}" />
      <label for="passphrase">Mã khóa chủ (MCP_SECRET_KEY)</label>
      <input id="passphrase" name="passphrase" type="password" autocomplete="current-password" autofocus />
      <div class="actions">
        <button type="submit" name="decision" value="deny" class="deny">Từ chối / Deny</button>
        <button type="submit" name="decision" value="approve" class="approve">Cho phép / Approve</button>
      </div>
    </form>
  </div>
</body>
</html>"""


class OAuthASGIWrapper:
    """Raw ASGI middleware handling OAuth 2.1 endpoints, /health, and Bearer protection for /mcp.

    Never inherits from Starlette's BaseHTTPMiddleware so Streamable HTTP SSE streams stay intact.
    """

    def __init__(
        self,
        app: ASGIApp,
        *,
        settings: Settings,
        store: OAuthStore,
        mcp_path: str = "/mcp",
    ) -> None:
        self.app = app
        self.settings = settings
        self.store = store
        self.mcp_path = mcp_path.rstrip("/") or "/mcp"
        self._dcr_limiter = SlidingWindowLimiter(DCR_LIMIT, DCR_WINDOW_SEC)
        self._global_dcr_limiter = SlidingWindowLimiter(GLOBAL_DCR_LIMIT, DCR_WINDOW_SEC, max_keys=4)
        self._auth_fail_limiter = SlidingWindowLimiter(AUTH_FAIL_LIMIT, AUTH_FAIL_WINDOW_SEC)
        self._global_auth_fail_limiter = SlidingWindowLimiter(GLOBAL_AUTH_FAIL_LIMIT, AUTH_FAIL_WINDOW_SEC, max_keys=4)
        self._pending_csrf: dict[str, PendingAuthRequest] = {}

        if settings.oauth_client_id:
            auth_method = (
                "client_secret_post" if settings.oauth_client_secret else "none"
            )
            self.store.register_client(
                client_id=settings.oauth_client_id,
                client_secret=settings.oauth_client_secret,
                client_name="Pre-registered MCP Client",
                redirect_uris=settings.oauth_redirect_uris,
                token_endpoint_auth_method=auth_method,
            )

    def _prune_csrf(self) -> None:
        now = time.monotonic()
        expired = [k for k, v in self._pending_csrf.items() if v.expires_at <= now]
        for k in expired:
            self._pending_csrf.pop(k, None)
        while len(self._pending_csrf) >= MAX_PENDING_CSRF:
            oldest = next(iter(self._pending_csrf))
            self._pending_csrf.pop(oldest, None)

    def _valid_resource(self, resource: str | None, base_url: str) -> bool:
        if not resource:
            return True
        norm = resource.rstrip("/")
        return norm in {base_url, f"{base_url}{self.mcp_path}"}

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", "/"))

        if method == "OPTIONS":
            await self.app(scope, receive, send)
            return

        # Health endpoint
        if path == "/health" and method == "GET":
            res = JSONResponse({"status": "ok", "server": "LocalWorkspaceMCP"})
            await res(scope, receive, send)
            return

        # OAuth 2.1 Discovery (RFC 9728 & RFC 8414)
        if method == "GET" and path in {
            "/.well-known/oauth-protected-resource",
            f"/.well-known/oauth-protected-resource{self.mcp_path}",
        }:
            res = self._handle_protected_resource_metadata(scope)
            await res(scope, receive, send)
            return

        if method == "GET" and path in {
            "/.well-known/oauth-authorization-server",
            "/.well-known/openid-configuration",
        }:
            res = self._handle_auth_server_metadata(scope)
            await res(scope, receive, send)
            return

        # OAuth 2.1 Protocol Endpoints
        if path == "/oauth/register" and method == "POST":
            res = await self._handle_register(Request(scope, receive))
            await res(scope, receive, send)
            return

        if path == "/oauth/authorize" and method in {"GET", "POST"}:
            res = await self._handle_authorize(Request(scope, receive))
            await res(scope, receive, send)
            return

        if path == "/oauth/token" and method == "POST":
            res = await self._handle_token(Request(scope, receive))
            await res(scope, receive, send)
            return

        if path == "/oauth/revoke" and method == "POST":
            res = await self._handle_revoke(Request(scope, receive))
            await res(scope, receive, send)
            return

        # Protect /mcp (and any sub-paths)
        if path == self.mcp_path or path.startswith(self.mcp_path + "/"):
            auth_err = self._authenticate_mcp_request(scope)
            if auth_err is not None:
                await auth_err(scope, receive, send)
                return

        await self.app(scope, receive, send)

    def _handle_protected_resource_metadata(self, scope: Scope) -> JSONResponse:
        base = resolve_public_base_url(scope, self.settings)
        return JSONResponse(
            {
                "resource": f"{base}{self.mcp_path}",
                "authorization_servers": [base],
                "bearer_methods_supported": ["header"],
                "scopes_supported": ["mcp:tools"],
            }
        )

    def _handle_auth_server_metadata(self, scope: Scope) -> JSONResponse:
        base = resolve_public_base_url(scope, self.settings)
        payload: dict[str, Any] = {
            "issuer": base,
            "authorization_endpoint": f"{base}/oauth/authorize",
            "token_endpoint": f"{base}/oauth/token",
            "revocation_endpoint": f"{base}/oauth/revoke",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": [
                "none",
                "client_secret_post",
                "client_secret_basic",
            ],
            "scopes_supported": ["mcp:tools"],
        }
        if self.settings.oauth_allow_dcr:
            payload["registration_endpoint"] = f"{base}/oauth/register"
        return JSONResponse(payload)

    async def _handle_register(self, request: Request) -> JSONResponse:
        if not self.settings.oauth_allow_dcr:
            return JSONResponse(
                {"error": "invalid_request", "error_description": "Dynamic client registration is disabled."},
                status_code=403,
            )

        ip = _client_ip(request.scope, trust_cf_header=self.settings.trust_cf_header)
        if not self._dcr_limiter.record(ip) or not self._global_dcr_limiter.record("global"):
            return JSONResponse(
                {"error": "too_many_requests", "error_description": "DCR rate limit exceeded."},
                status_code=429,
            )

        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)

        if not isinstance(body, dict):
            return JSONResponse({"error": "invalid_client_metadata"}, status_code=400)

        raw_uris = body.get("redirect_uris")
        if not isinstance(raw_uris, list) or not raw_uris:
            return JSONResponse(
                {"error": "invalid_redirect_uri", "error_description": "redirect_uris must be a non-empty list."},
                status_code=400,
            )

        validated_uris: list[str] = []
        for uri in raw_uris:
            if not isinstance(uri, str):
                return JSONResponse({"error": "invalid_redirect_uri"}, status_code=400)
            try:
                validated_uris.append(validate_redirect_uri(uri))
            except ValueError as exc:
                return JSONResponse(
                    {"error": "invalid_redirect_uri", "error_description": str(exc)},
                    status_code=400,
                )

        auth_method = str(body.get("token_endpoint_auth_method", "none")).strip() or "none"
        if auth_method not in {"none", "client_secret_post", "client_secret_basic"}:
            return JSONResponse(
                {"error": "invalid_client_metadata", "error_description": "Unsupported token_endpoint_auth_method."},
                status_code=400,
            )

        client_name = str(body.get("client_name", "MCP Client")).strip()[:120] or "MCP Client"
        grant_types = body.get("grant_types")
        if not isinstance(grant_types, list) or not grant_types:
            grant_types = ["authorization_code", "refresh_token"]
        else:
            grant_types = [str(g) for g in grant_types if str(g) in {"authorization_code", "refresh_token"}]
            if "authorization_code" not in grant_types:
                grant_types.append("authorization_code")

        client, plain_secret = self.store.register_client(
            client_name=client_name,
            redirect_uris=validated_uris,
            grant_types=grant_types,
            token_endpoint_auth_method=auth_method,
        )

        resp: dict[str, Any] = {
            "client_id": client.client_id,
            "client_id_issued_at": client.created_at,
            "client_name": client.client_name,
            "redirect_uris": list(client.redirect_uris),
            "grant_types": list(client.grant_types),
            "response_types": ["code"],
            "token_endpoint_auth_method": client.token_endpoint_auth_method,
        }
        if plain_secret is not None:
            resp["client_secret"] = plain_secret
            resp["client_secret_expires_at"] = 0

        return JSONResponse(resp, status_code=201)

    async def _handle_authorize(self, request: Request) -> Response:
        self._prune_csrf()
        base = resolve_public_base_url(request.scope, self.settings)

        if request.method == "GET":
            q = request.query_params
            response_type = q.get("response_type", "")
            client_id = q.get("client_id", "")
            redirect_uri = q.get("redirect_uri", "")
            code_challenge = q.get("code_challenge", "")
            code_challenge_method = q.get("code_challenge_method", "")
            scope = q.get("scope", "mcp:tools") or "mcp:tools"
            state = q.get("state")
            resource = q.get("resource")

            client = self.store.get_client(client_id) if client_id else None
            if client is None:
                return JSONResponse(
                    {"error": "invalid_client", "error_description": "Unknown client_id."},
                    status_code=400,
                )
            if not redirect_uri or redirect_uri not in client.redirect_uris:
                return JSONResponse(
                    {"error": "invalid_redirect_uri", "error_description": "redirect_uri does not match registered client."},
                    status_code=400,
                )
            if response_type != "code":
                params = {"error": "unsupported_response_type"}
                if state:
                    params["state"] = state
                return RedirectResponse(_append_query_params(redirect_uri, params), status_code=302)
            if not code_challenge or code_challenge_method != "S256":
                params = {
                    "error": "invalid_request",
                    "error_description": "PKCE S256 code_challenge is required.",
                }
                if state:
                    params["state"] = state
                return RedirectResponse(_append_query_params(redirect_uri, params), status_code=302)
            if not self._valid_resource(resource, base):
                params = {"error": "invalid_target", "error_description": "Invalid resource parameter."}
                if state:
                    params["state"] = state
                return RedirectResponse(_append_query_params(redirect_uri, params), status_code=302)

            csrf = secrets.token_urlsafe(24)
            self._pending_csrf[csrf] = PendingAuthRequest(
                client_id=client.client_id,
                client_name=client.client_name,
                redirect_uri=redirect_uri,
                code_challenge=code_challenge,
                code_challenge_method=code_challenge_method,
                scope=scope,
                state=state,
                resource=resource,
                expires_at=time.monotonic() + CSRF_TTL_SEC,
            )
            return HTMLResponse(
                _render_consent_page(
                    csrf_token=csrf,
                    client_name=client.client_name,
                    scope=scope,
                    resource=resource,
                )
            )

        # POST /oauth/authorize
        body_bytes = await request.body()
        form = parse_qs(body_bytes.decode("utf-8", errors="ignore"), keep_blank_values=True)
        csrf_token = (form.get("csrf_token") or [""])[0]
        decision = (form.get("decision") or ["approve"])[0]
        passphrase = (form.get("passphrase") or [""])[0]

        pending = self._pending_csrf.pop(csrf_token, None)
        if pending is None or pending.expires_at <= time.monotonic():
            return HTMLResponse(
                "<h3>Phiên xác thực đã hết hạn hoặc không hợp lệ. Vui lòng thử kết nối lại từ Gemini.</h3>",
                status_code=400,
            )

        if decision == "deny":
            params = {"error": "access_denied", "error_description": "User denied authorization."}
            if pending.state:
                params["state"] = pending.state
            return RedirectResponse(_append_query_params(pending.redirect_uri, params), status_code=302)

        ip = _client_ip(request.scope, trust_cf_header=self.settings.trust_cf_header)
        if self._auth_fail_limiter.is_limited(ip) or self._global_auth_fail_limiter.is_limited("global"):
            return HTMLResponse(
                "<h3>Quá nhiều lần nhập sai mã khóa. Vui lòng thử lại sau 5 phút.</h3>",
                status_code=429,
            )

        if not passphrase or not hmac.compare_digest(passphrase.strip(), self.settings.secret_key):
            self._auth_fail_limiter.record(ip)
            self._global_auth_fail_limiter.record("global")
            new_csrf = secrets.token_urlsafe(24)
            self._pending_csrf[new_csrf] = PendingAuthRequest(
                client_id=pending.client_id,
                client_name=pending.client_name,
                redirect_uri=pending.redirect_uri,
                code_challenge=pending.code_challenge,
                code_challenge_method=pending.code_challenge_method,
                scope=pending.scope,
                state=pending.state,
                resource=pending.resource,
                expires_at=time.monotonic() + CSRF_TTL_SEC,
            )
            return HTMLResponse(
                _render_consent_page(
                    csrf_token=new_csrf,
                    client_name=pending.client_name,
                    scope=pending.scope,
                    resource=pending.resource,
                    error_msg="Sai mã khóa chủ (MCP_SECRET_KEY). Vui lòng thử lại.",
                ),
                status_code=401,
            )

        self._auth_fail_limiter.reset(ip)
        code = self.store.create_auth_code(
            client_id=pending.client_id,
            redirect_uri=pending.redirect_uri,
            code_challenge=pending.code_challenge,
            code_challenge_method=pending.code_challenge_method,
            scope=pending.scope,
            resource=pending.resource,
        )
        params = {"code": code}
        if pending.state:
            params["state"] = pending.state
        return RedirectResponse(_append_query_params(pending.redirect_uri, params), status_code=302)

    async def _parse_form_or_json(self, request: Request) -> dict[str, str]:
        ctype = request.headers.get("content-type", "").lower()
        raw = await request.body()
        if "application/json" in ctype:
            try:
                parsed = json.loads(raw.decode("utf-8"))
                if isinstance(parsed, dict):
                    return {str(k): str(v) for k, v in parsed.items() if v is not None}
            except Exception:
                return {}
            return {}
        parsed_qs = parse_qs(raw.decode("utf-8", errors="ignore"), keep_blank_values=True)
        return {k: vals[0] for k, vals in parsed_qs.items() if vals}

    def _authenticate_token_client(
        self, request: Request, params: dict[str, str]
    ) -> tuple[OAuthClient | None, JSONResponse | None]:
        basic_id, basic_secret = _parse_basic_auth(request.headers.get("authorization", ""))
        client_id = basic_id or params.get("client_id", "").strip()
        client_secret = basic_secret if basic_id else params.get("client_secret")

        if not client_id:
            return None, JSONResponse({"error": "invalid_client"}, status_code=401)
        client = self.store.get_client(client_id)
        if client is None:
            return None, JSONResponse({"error": "invalid_client"}, status_code=401)
        if not self.store.verify_client_secret(client, client_secret):
            return None, JSONResponse({"error": "invalid_client"}, status_code=401)
        return client, None

    async def _handle_token(self, request: Request) -> JSONResponse:
        params = await self._parse_form_or_json(request)
        grant_type = params.get("grant_type", "")
        client, err = self._authenticate_token_client(request, params)
        if err is not None or client is None:
            return err or JSONResponse({"error": "invalid_client"}, status_code=401)

        if grant_type == "authorization_code":
            raw_code = params.get("code", "")
            redirect_uri = params.get("redirect_uri", "")
            code_verifier = params.get("code_verifier", "")
            resource = params.get("resource")
            if not raw_code or not redirect_uri or not code_verifier:
                return JSONResponse(
                    {"error": "invalid_request", "error_description": "Missing code, redirect_uri, or code_verifier."},
                    status_code=400,
                )

            auth_code = self.store.consume_auth_code(raw_code)
            if auth_code is None:
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": "Authorization code invalid, expired, or already used."},
                    status_code=400,
                )
            if auth_code.client_id != client.client_id or auth_code.redirect_uri != redirect_uri:
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": "Client or redirect_uri mismatch."},
                    status_code=400,
                )
            if resource and auth_code.resource and resource.rstrip("/") != auth_code.resource.rstrip("/"):
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": "Resource mismatch."},
                    status_code=400,
                )
            try:
                expected_challenge = compute_s256_challenge(code_verifier)
            except UnicodeEncodeError:
                return JSONResponse({"error": "invalid_grant"}, status_code=400)
            if not hmac.compare_digest(expected_challenge, auth_code.code_challenge):
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": "PKCE verification failed."},
                    status_code=400,
                )

            access, refresh, ttl = self.store.issue_token_pair(
                client_id=client.client_id,
                scope=auth_code.scope,
                resource=auth_code.resource or resource,
            )
            return JSONResponse(
                {
                    "access_token": access,
                    "token_type": "Bearer",
                    "expires_in": ttl,
                    "refresh_token": refresh,
                    "scope": auth_code.scope,
                },
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )

        if grant_type == "refresh_token":
            raw_refresh = params.get("refresh_token", "")
            if not raw_refresh:
                return JSONResponse({"error": "invalid_request"}, status_code=400)
            rotated = self.store.rotate_refresh_token(raw_refresh, client_id=client.client_id)
            if rotated is None:
                return JSONResponse(
                    {"error": "invalid_grant", "error_description": "Refresh token invalid, expired, or revoked."},
                    status_code=400,
                )
            access, refresh, ttl, scope = rotated
            return JSONResponse(
                {
                    "access_token": access,
                    "token_type": "Bearer",
                    "expires_in": ttl,
                    "refresh_token": refresh,
                    "scope": scope,
                },
                headers={"Cache-Control": "no-store", "Pragma": "no-cache"},
            )

        return JSONResponse({"error": "unsupported_grant_type"}, status_code=400)

    async def _handle_revoke(self, request: Request) -> JSONResponse:
        """RFC 7009 token revocation endpoint."""
        params = await self._parse_form_or_json(request)
        token = params.get("token", "").strip()
        if not token:
            return JSONResponse({"error": "invalid_request"}, status_code=400)

        # Allow revocation via client credentials OR by presenting the valid token itself
        basic_id, _ = _parse_basic_auth(request.headers.get("authorization", ""))
        if basic_id or params.get("client_id"):
            client, err = self._authenticate_token_client(request, params)
            if err is not None or client is None:
                return err or JSONResponse({"error": "invalid_client"}, status_code=401)
            self.store.revoke_token(token, client_id=client.client_id)
            return JSONResponse({"revoked": True}, status_code=200)

        auth_header = request.headers.get("authorization", "").strip()
        bearer = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else ""
        if bearer and self.store.verify_access_token(bearer) is not None:
            self.store.revoke_token(token)
            return JSONResponse({"revoked": True}, status_code=200)

        return JSONResponse({"error": "invalid_client"}, status_code=401)

    def _authenticate_mcp_request(self, scope: Scope) -> JSONResponse | None:
        base = resolve_public_base_url(scope, self.settings)
        www_auth = (
            f'Bearer resource_metadata="{base}/.well-known/oauth-protected-resource{self.mcp_path}"'
        )
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        auth_header = headers.get(b"authorization", b"").decode("utf-8", errors="ignore").strip()
        api_key = headers.get(b"x-api-key", b"").decode("utf-8", errors="ignore").strip()

        token = ""
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
        elif api_key and self.settings.allow_static_bearer:
            token = api_key

        if not token:
            return JSONResponse(
                {"error": "unauthorized", "error_description": "Missing Bearer token."},
                status_code=401,
                headers={"WWW-Authenticate": www_auth},
            )

        # 1. Primary path: valid OAuth 2.1 access token from SQLite store
        if self.store.verify_access_token(token) is not None:
            return None

        # 2. Optional local dev path: static Bearer key (off by default on VPS, rate-limited)
        if self.settings.allow_static_bearer:
            ip = _client_ip(scope, trust_cf_header=self.settings.trust_cf_header)
            if self._auth_fail_limiter.is_limited(ip) or self._global_auth_fail_limiter.is_limited("global"):
                return JSONResponse(
                    {"error": "too_many_requests", "error_description": "Too many failed auth attempts."},
                    status_code=429,
                )
            if hmac.compare_digest(token, self.settings.secret_key):
                self._auth_fail_limiter.reset(ip)
                return None
            self._auth_fail_limiter.record(ip)
            self._global_auth_fail_limiter.record("global")

        return JSONResponse(
            {"error": "invalid_token", "error_description": "Invalid or expired Bearer token."},
            status_code=401,
            headers={"WWW-Authenticate": www_auth},
        )
