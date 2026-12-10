"""End-to-end tests for OAuth 2.1 + PKCE + DCR, HMAC key rotation, revocation, and static Bearer."""

from __future__ import annotations

import re
import secrets
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from starlette.responses import JSONResponse
from starlette.types import Receive, Scope, Send

from auth import OAuthASGIWrapper, compute_s256_challenge
from config import Settings
from oauth_store import OAuthStore


async def _dummy_mcp_app(scope: Scope, receive: Receive, send: Send) -> None:
    if scope["type"] == "http":
        res = JSONResponse({"ok": True, "path": scope["path"]})
        await res(scope, receive, send)


def _make_auth_app(
    tmp_path: Path,
    *,
    secret_key: str = "super-secret-owner-passphrase-1234567890",
    public_url: str | None = "https://my-vps.tail1234.ts.net",
    allow_static_bearer: bool = False,
    allow_dcr: bool = True,
    client_id: str | None = None,
    client_secret: str | None = None,
    redirect_uris: str = "",
) -> tuple[OAuthASGIWrapper, OAuthStore, Settings]:
    env = {
        "MCP_SECRET_KEY": secret_key,
        "MCP_DATA_DIR": str(tmp_path / "data"),
        "MCP_ALLOW_STATIC_BEARER": "true" if allow_static_bearer else "false",
        "MCP_OAUTH_ALLOW_DCR": "true" if allow_dcr else "false",
    }
    if public_url:
        env["MCP_PUBLIC_URL"] = public_url
    if client_id:
        env["MCP_OAUTH_CLIENT_ID"] = client_id
        env["MCP_OAUTH_REDIRECT_URIS"] = redirect_uris
        if client_secret:
            env["MCP_OAUTH_CLIENT_SECRET"] = client_secret
    settings = Settings.from_env(env, load_dotenv_file=False)
    store = OAuthStore(settings.data_dir / "oauth.db", settings.secret_key)
    app = OAuthASGIWrapper(_dummy_mcp_app, settings=settings, store=store, mcp_path="/mcp")
    return app, store, settings


def _extract_csrf(html_text: str) -> str:
    m = re.search(r'name="csrf_token"\s+value="([^"]+)"', html_text)
    assert m is not None, "csrf_token hidden input not found"
    return m.group(1)


@pytest.mark.anyio
async def test_full_oauth_21_dcr_pkce_refresh_revoke_and_key_rotation(tmp_path: Path):
    secret = "owner-passphrase-very-strong-0001"
    app, store, _ = _make_auth_app(tmp_path, secret_key=secret)

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # 1. /health is public
        r = await client.get("/health")
        assert r.status_code == 200
        assert r.json()["status"] == "ok"

        # 2. Unauthenticated /mcp -> 401 with RFC 9728 resource_metadata
        r = await client.post("/mcp")
        assert r.status_code == 401
        www_auth = r.headers["www-authenticate"]
        assert 'resource_metadata="https://my-vps.tail1234.ts.net/.well-known/oauth-protected-resource/mcp"' in www_auth

        # 3. Static bearer is OFF by default even with exact MCP_SECRET_KEY!
        r = await client.post("/mcp", headers={"Authorization": f"Bearer {secret}"})
        assert r.status_code == 401

        # 4. Discovery endpoints
        pr = await client.get("/.well-known/oauth-protected-resource/mcp")
        assert pr.status_code == 200
        assert pr.json()["resource"] == "https://my-vps.tail1234.ts.net/mcp"
        assert pr.json()["authorization_servers"] == ["https://my-vps.tail1234.ts.net"]

        as_meta = await client.get("/.well-known/oauth-authorization-server")
        assert as_meta.status_code == 200
        meta = as_meta.json()
        assert meta["registration_endpoint"] == "https://my-vps.tail1234.ts.net/oauth/register"
        assert "S256" in meta["code_challenge_methods_supported"]

        # 5. DCR rejects bad redirect URIs and accepts Gemini's HTTPS callback
        bad_reg = await client.post(
            "/oauth/register",
            json={"client_name": "Evil", "redirect_uris": ["http://evil.example/cb"]},
        )
        assert bad_reg.status_code == 400

        redirect_uri = "https://oauth-redirect.googleusercontent.com/r/gemini-project"
        reg = await client.post(
            "/oauth/register",
            json={
                "client_name": "Google Gemini",
                "redirect_uris": [redirect_uri],
                "token_endpoint_auth_method": "none",
            },
        )
        assert reg.status_code == 201
        cid = reg.json()["client_id"]

        # 6. Authorize GET -> HTML form with CSRF token
        verifier = secrets.token_urlsafe(48)
        challenge = compute_s256_challenge(verifier)
        auth_get = await client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "scope": "mcp:tools",
                "state": "xyz-state",
                "resource": "https://my-vps.tail1234.ts.net/mcp",
            },
        )
        assert auth_get.status_code == 200
        csrf = _extract_csrf(auth_get.text)

        # 7. Wrong password -> 401 with fresh CSRF
        wrong_post = await client.post(
            "/oauth/authorize",
            data={"csrf_token": csrf, "decision": "approve", "passphrase": "wrong"},
            follow_redirects=False,
        )
        assert wrong_post.status_code == 401
        csrf2 = _extract_csrf(wrong_post.text)

        # 8. Correct password -> 302 redirect with code + state
        ok_post = await client.post(
            "/oauth/authorize",
            data={"csrf_token": csrf2, "decision": "approve", "passphrase": secret},
            follow_redirects=False,
        )
        assert ok_post.status_code == 302
        loc = ok_post.headers["location"]
        assert loc.startswith(redirect_uri)
        qs = parse_qs(urlsplit(loc).query)
        code = qs["code"][0]
        assert qs["state"][0] == "xyz-state"

        # 9. Wrong PKCE verifier fails AND consumes single-use code (cannot replay)
        bad_tok = await client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": cid,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": "wrong-verifier",
            },
        )
        assert bad_tok.status_code == 400

        # Replay of consumed code fails even with right verifier
        replay = await client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": cid,
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert replay.status_code == 400

        # Mint fresh code and exchange with valid PKCE verifier
        auth_get2 = await client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "resource": "https://my-vps.tail1234.ts.net/mcp",
            },
        )
        ok_post2 = await client.post(
            "/oauth/authorize",
            data={"csrf_token": _extract_csrf(auth_get2.text), "decision": "approve", "passphrase": secret},
            follow_redirects=False,
        )
        code2 = parse_qs(urlsplit(ok_post2.headers["location"]).query)["code"][0]

        tok = await client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": cid,
                "code": code2,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
                "resource": "https://my-vps.tail1234.ts.net/mcp",
            },
        )
        assert tok.status_code == 200
        tok_data = tok.json()
        access_token = tok_data["access_token"]
        refresh_token = tok_data["refresh_token"]

        # 10. Access /mcp with OAuth access token -> 200!
        mcp_ok = await client.post("/mcp", headers={"Authorization": f"Bearer {access_token}"})
        assert mcp_ok.status_code == 200

        # 11. Persistence across store reload (simulates VPS restart)
        reloaded_store = OAuthStore(tmp_path / "data" / "oauth.db", secret)
        assert reloaded_store.verify_access_token(access_token) is not None

        # 12. Rotating MCP_SECRET_KEY automatically invalidates old tokens (HMAC bound!)
        rotated_store = OAuthStore(tmp_path / "data" / "oauth.db", "brand-new-secret-key-99999999")
        assert rotated_store.verify_access_token(access_token) is None

        # 13. Refresh token rotation
        ref = await client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "client_id": cid, "refresh_token": refresh_token},
        )
        assert ref.status_code == 200
        new_access = ref.json()["access_token"]
        new_refresh = ref.json()["refresh_token"]
        assert new_refresh != refresh_token

        # Old refresh token can no longer be reused
        old_ref = await client.post(
            "/oauth/token",
            data={"grant_type": "refresh_token", "client_id": cid, "refresh_token": refresh_token},
        )
        assert old_ref.status_code == 400

        # 14. Explicit RFC 7009 revocation
        rev = await client.post(
            "/oauth/revoke",
            data={"token": new_access, "client_id": cid},
        )
        assert rev.status_code == 200
        assert (await client.post("/mcp", headers={"Authorization": f"Bearer {new_access}"})).status_code == 401


@pytest.mark.anyio
async def test_preregistered_client_dcr_disabled_and_forwarded_headers(tmp_path: Path):
    redirect_uri = "https://oauth-redirect.googleusercontent.com/r/custom"
    app, _, _ = _make_auth_app(
        tmp_path,
        public_url=None,
        allow_dcr=False,
        client_id="my-client",
        client_secret="my-client-secret",
        redirect_uris=redirect_uri,
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        meta = await client.get(
            "/.well-known/oauth-authorization-server",
            headers={"X-Forwarded-Proto": "https", "X-Forwarded-Host": "mcp.example.com"},
        )
        assert meta.status_code == 200
        assert meta.json()["issuer"] == "https://mcp.example.com"
        assert "registration_endpoint" not in meta.json()

        reg = await client.post("/oauth/register", json={"redirect_uris": [redirect_uri]})
        assert reg.status_code == 403


@pytest.mark.anyio
async def test_static_bearer_rate_limit_when_enabled(tmp_path: Path):
    secret = "local-dev-secret-key-1234567890"
    app, _, _ = _make_auth_app(tmp_path, secret_key=secret, allow_static_bearer=True)
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Even if attacker rotates fake leftmost X-Forwarded-For entries, rightmost proxy hop triggers 429
        for i in range(5):
            r = await client.post(
                "/mcp",
                headers={
                    "Authorization": "Bearer wrong-key",
                    "X-Forwarded-For": f"198.51.100.{i}, 203.0.113.9",
                },
            )
            assert r.status_code == 401
        r6 = await client.post(
            "/mcp",
            headers={
                "Authorization": "Bearer wrong-key",
                "X-Forwarded-For": "198.51.100.250, 203.0.113.9",
            },
        )
        assert r6.status_code == 429


@pytest.mark.anyio
async def test_authorize_post_bruteforce_429_cf_header_untrusted_and_deny_decision(tmp_path: Path):
    secret = "owner-authorize-passphrase-123456"
    app, _, _ = _make_auth_app(tmp_path, secret_key=secret)
    transport = httpx.ASGITransport(app=app)
    redirect_uri = "https://oauth-redirect.googleusercontent.com/r/auth-edge"

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        reg = await client.post(
            "/oauth/register",
            json={"client_name": "Gemini Edge", "redirect_uris": [redirect_uri]},
        )
        cid = reg.json()["client_id"]
        challenge = compute_s256_challenge(secrets.token_urlsafe(40))

        # 1. Deny decision redirects with error=access_denied
        g_deny = await client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": cid,
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "st-deny",
            },
        )
        p_deny = await client.post(
            "/oauth/authorize",
            data={"csrf_token": _extract_csrf(g_deny.text), "decision": "deny", "passphrase": ""},
            follow_redirects=False,
        )
        assert p_deny.status_code == 302
        deny_qs = parse_qs(urlsplit(p_deny.headers["location"]).query)
        assert deny_qs["error"][0] == "access_denied"
        assert deny_qs["state"][0] == "st-deny"

        # 2. Forged CF-Connecting-IP headers CANNOT bypass 5-attempt /oauth/authorize limit when MCP_TRUST_CF_HEADER=false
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
        csrf = _extract_csrf(g.text)
        for i in range(5):
            bad = await client.post(
                "/oauth/authorize",
                headers={"CF-Connecting-IP": f"192.0.2.{i + 1}"},
                data={"csrf_token": csrf, "decision": "approve", "passphrase": "wrong-password"},
                follow_redirects=False,
            )
            assert bad.status_code == 401
            csrf = _extract_csrf(bad.text)

        blocked = await client.post(
            "/oauth/authorize",
            headers={"CF-Connecting-IP": "192.0.2.250"},
            data={"csrf_token": csrf, "decision": "approve", "passphrase": secret},
            follow_redirects=False,
        )
        assert blocked.status_code == 429


@pytest.mark.anyio
async def test_confidential_client_secret_exchange_and_expired_code_and_token(tmp_path: Path):
    import base64

    secret = "owner-confidential-secret-123456"
    redirect_uri = "https://oauth-redirect.googleusercontent.com/r/confidential"
    app, store, _ = _make_auth_app(
        tmp_path,
        secret_key=secret,
        allow_dcr=False,
        client_id="conf-client",
        client_secret="conf-client-secret-xyz",
        redirect_uris=redirect_uri,
    )
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        verifier = secrets.token_urlsafe(40)
        challenge = compute_s256_challenge(verifier)
        g = await client.get(
            "/oauth/authorize",
            params={
                "response_type": "code",
                "client_id": "conf-client",
                "redirect_uri": redirect_uri,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
            },
        )
        p = await client.post(
            "/oauth/authorize",
            data={"csrf_token": _extract_csrf(g.text), "decision": "approve", "passphrase": secret},
            follow_redirects=False,
        )
        code = parse_qs(urlsplit(p.headers["location"]).query)["code"][0]

        # Wrong client_secret rejected with 401 before consuming code
        bad_sec = await client.post(
            "/oauth/token",
            data={
                "grant_type": "authorization_code",
                "client_id": "conf-client",
                "client_secret": "wrong-secret",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert bad_sec.status_code == 401

        # HTTP Basic client_secret_basic succeeds
        basic = base64.b64encode(b"conf-client:conf-client-secret-xyz").decode("ascii")
        ok_tok = await client.post(
            "/oauth/token",
            headers={"Authorization": f"Basic {basic}"},
            data={
                "grant_type": "authorization_code",
                "code": code,
                "redirect_uri": redirect_uri,
                "code_verifier": verifier,
            },
        )
        assert ok_tok.status_code == 200
        assert (await client.post("/mcp", headers={"Authorization": f"Bearer {ok_tok.json()['access_token']}"})).status_code == 200

        # Expired auth code & expired access token are rejected
        exp_code = store.create_auth_code(
            client_id="conf-client",
            redirect_uri=redirect_uri,
            code_challenge=challenge,
            code_challenge_method="S256",
            scope="mcp:tools",
            ttl_sec=-5,
        )
        assert store.consume_auth_code(exp_code) is None

        exp_access, exp_refresh, _ = store.issue_token_pair(
            client_id="conf-client",
            scope="mcp:tools",
            access_ttl_sec=-5,
            refresh_ttl_sec=-5,
        )
        assert store.verify_access_token(exp_access) is None
        assert store.rotate_refresh_token(exp_refresh, client_id="conf-client") is None
