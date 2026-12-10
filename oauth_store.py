"""SQLite-backed OAuth 2.1 store with HMAC-SHA256 key-bound secret/token hashing."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Generator, Iterable

ACCESS_TOKEN_TTL_SEC = 3600
REFRESH_TOKEN_TTL_SEC = 90 * 24 * 3600
AUTH_CODE_TTL_SEC = 300
MAX_STORED_CLIENTS = 500


@dataclass(frozen=True)
class OAuthClient:
    client_id: str
    client_secret_hash: str | None
    client_name: str
    redirect_uris: tuple[str, ...]
    grant_types: tuple[str, ...]
    token_endpoint_auth_method: str
    created_at: int


@dataclass(frozen=True)
class OAuthCode:
    client_id: str
    redirect_uri: str
    code_challenge: str
    code_challenge_method: str
    scope: str
    resource: str | None
    expires_at: int


@dataclass(frozen=True)
class OAuthToken:
    token_type: str  # "access" or "refresh"
    client_id: str
    scope: str
    resource: str | None
    expires_at: int


class OAuthStore:
    """Persistent single-owner OAuth 2.1 store bound cryptographically to MCP_SECRET_KEY."""

    def __init__(self, db_path: str | Path, secret_key: str) -> None:
        self.db_path = Path(db_path).expanduser().resolve()
        self._secret_bytes = secret_key.encode("utf-8")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _hash_secret(self, raw_value: str) -> str:
        return hmac.new(self._secret_bytes, raw_value.encode("utf-8"), hashlib.sha256).hexdigest()

    @contextmanager
    def _session(self, *, immediate: bool = False) -> Generator[sqlite3.Connection, None, None]:
        """Yield a SQLite connection with deterministic transaction & guaranteed close()."""
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys=ON;")
            if immediate:
                conn.execute("BEGIN IMMEDIATE")
            else:
                conn.execute("BEGIN")
            try:
                yield conn
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            else:
                if conn.in_transaction:
                    conn.execute("COMMIT")
        finally:
            conn.close()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA foreign_keys=ON;")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS oauth_clients (
                    client_id TEXT PRIMARY KEY,
                    client_secret_hash TEXT,
                    client_name TEXT NOT NULL,
                    redirect_uris_json TEXT NOT NULL,
                    grant_types_json TEXT NOT NULL,
                    token_endpoint_auth_method TEXT NOT NULL,
                    created_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS oauth_codes (
                    code_hash TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL,
                    redirect_uri TEXT NOT NULL,
                    code_challenge TEXT NOT NULL,
                    code_challenge_method TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT,
                    expires_at INTEGER NOT NULL,
                    used INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS oauth_tokens (
                    token_hash TEXT PRIMARY KEY,
                    token_type TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    resource TEXT,
                    expires_at INTEGER NOT NULL,
                    revoked INTEGER NOT NULL DEFAULT 0
                );

                CREATE INDEX IF NOT EXISTS idx_tokens_expires ON oauth_tokens(expires_at);
                CREATE INDEX IF NOT EXISTS idx_codes_expires ON oauth_codes(expires_at);
                """
            )
        finally:
            conn.close()

        if os.name != "nt":
            try:
                os.chmod(self.db_path, 0o600)
            except OSError:
                pass

    def _cleanup_expired(self, conn: sqlite3.Connection, now: int) -> None:
        conn.execute("DELETE FROM oauth_codes WHERE expires_at <= ? OR used = 1", (now,))
        conn.execute("DELETE FROM oauth_tokens WHERE expires_at <= ? OR revoked = 1", (now,))

    def register_client(
        self,
        *,
        client_name: str,
        redirect_uris: Iterable[str],
        grant_types: Iterable[str] = ("authorization_code", "refresh_token"),
        token_endpoint_auth_method: str = "none",
        client_id: str | None = None,
        client_secret: str | None = None,
    ) -> tuple[OAuthClient, str | None]:
        """Register or upsert an OAuth client. Returns (client, plaintext_secret_or_None)."""
        cid = client_id or f"mcp_{secrets.token_urlsafe(18)}"
        uris = tuple(dict.fromkeys(redirect_uris))
        grants = tuple(dict.fromkeys(grant_types))
        now = int(time.time())

        plain_secret: str | None = None
        secret_hash: str | None = None
        if client_secret is not None:
            plain_secret = client_secret
            secret_hash = self._hash_secret(client_secret)
        elif token_endpoint_auth_method in {"client_secret_post", "client_secret_basic"}:
            plain_secret = secrets.token_urlsafe(32)
            secret_hash = self._hash_secret(plain_secret)

        with self._session(immediate=True) as conn:
            self._cleanup_expired(conn, now)
            total_clients = conn.execute("SELECT COUNT(*) FROM oauth_clients").fetchone()[0]
            if total_clients >= MAX_STORED_CLIENTS:
                # Prune oldest dynamically registered clients not owning active tokens
                conn.execute(
                    """
                    DELETE FROM oauth_clients
                    WHERE client_id IN (
                        SELECT c.client_id FROM oauth_clients c
                        WHERE c.client_id != ?
                          AND NOT EXISTS (
                              SELECT 1 FROM oauth_tokens t
                              WHERE t.client_id = c.client_id AND t.revoked = 0 AND t.expires_at > ?
                          )
                        ORDER BY c.created_at ASC
                        LIMIT 50
                    )
                    """,
                    (cid, now),
                )
            conn.execute(
                """
                INSERT INTO oauth_clients (
                    client_id, client_secret_hash, client_name,
                    redirect_uris_json, grant_types_json, token_endpoint_auth_method, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(client_id) DO UPDATE SET
                    client_secret_hash = excluded.client_secret_hash,
                    client_name = excluded.client_name,
                    redirect_uris_json = excluded.redirect_uris_json,
                    grant_types_json = excluded.grant_types_json,
                    token_endpoint_auth_method = excluded.token_endpoint_auth_method
                """,
                (
                    cid,
                    secret_hash,
                    client_name or "MCP Client",
                    json.dumps(list(uris)),
                    json.dumps(list(grants)),
                    token_endpoint_auth_method,
                    now,
                ),
            )
        return (
            OAuthClient(
                client_id=cid,
                client_secret_hash=secret_hash,
                client_name=client_name or "MCP Client",
                redirect_uris=uris,
                grant_types=grants,
                token_endpoint_auth_method=token_endpoint_auth_method,
                created_at=now,
            ),
            plain_secret,
        )

    def get_client(self, client_id: str) -> OAuthClient | None:
        with self._session() as conn:
            row = conn.execute(
                "SELECT * FROM oauth_clients WHERE client_id = ?", (client_id,)
            ).fetchone()
        if row is None:
            return None
        return OAuthClient(
            client_id=row["client_id"],
            client_secret_hash=row["client_secret_hash"],
            client_name=row["client_name"],
            redirect_uris=tuple(json.loads(row["redirect_uris_json"])),
            grant_types=tuple(json.loads(row["grant_types_json"])),
            token_endpoint_auth_method=row["token_endpoint_auth_method"],
            created_at=int(row["created_at"]),
        )

    def verify_client_secret(self, client: OAuthClient, candidate_secret: str | None) -> bool:
        if client.client_secret_hash is None:
            return True
        if not candidate_secret:
            return False
        candidate_hash = self._hash_secret(candidate_secret)
        return hmac.compare_digest(candidate_hash, client.client_secret_hash)

    def create_auth_code(
        self,
        *,
        client_id: str,
        redirect_uri: str,
        code_challenge: str,
        code_challenge_method: str,
        scope: str,
        resource: str | None = None,
        ttl_sec: int = AUTH_CODE_TTL_SEC,
    ) -> str:
        raw_code = secrets.token_urlsafe(32)
        code_hash = self._hash_secret(raw_code)
        now = int(time.time())
        expires_at = now + ttl_sec
        with self._session(immediate=True) as conn:
            self._cleanup_expired(conn, now)
            conn.execute(
                """
                INSERT INTO oauth_codes (
                    code_hash, client_id, redirect_uri, code_challenge,
                    code_challenge_method, scope, resource, expires_at, used
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    code_hash,
                    client_id,
                    redirect_uri,
                    code_challenge,
                    code_challenge_method,
                    scope,
                    resource,
                    expires_at,
                ),
            )
        return raw_code

    def consume_auth_code(self, raw_code: str) -> OAuthCode | None:
        """Atomically mark an unexpired, unused authorization code as consumed."""
        code_hash = self._hash_secret(raw_code)
        now = int(time.time())
        with self._session(immediate=True) as conn:
            row = conn.execute(
                """
                SELECT client_id, redirect_uri, code_challenge, code_challenge_method,
                       scope, resource, expires_at
                FROM oauth_codes
                WHERE code_hash = ? AND used = 0 AND expires_at > ?
                """,
                (code_hash, now),
            ).fetchone()
            if row is None:
                return None
            updated = conn.execute(
                "UPDATE oauth_codes SET used = 1 WHERE code_hash = ? AND used = 0",
                (code_hash,),
            ).rowcount
            if updated != 1:
                return None
            return OAuthCode(
                client_id=row["client_id"],
                redirect_uri=row["redirect_uri"],
                code_challenge=row["code_challenge"],
                code_challenge_method=row["code_challenge_method"],
                scope=row["scope"],
                resource=row["resource"],
                expires_at=int(row["expires_at"]),
            )

    def issue_token_pair(
        self,
        *,
        client_id: str,
        scope: str,
        resource: str | None = None,
        access_ttl_sec: int = ACCESS_TOKEN_TTL_SEC,
        refresh_ttl_sec: int = REFRESH_TOKEN_TTL_SEC,
    ) -> tuple[str, str, int]:
        """Mint and persist an access_token + refresh_token pair."""
        access_token = secrets.token_urlsafe(32)
        refresh_token = secrets.token_urlsafe(40)
        now = int(time.time())
        with self._session(immediate=True) as conn:
            self._cleanup_expired(conn, now)
            conn.execute(
                """
                INSERT INTO oauth_tokens (token_hash, token_type, client_id, scope, resource, expires_at, revoked)
                VALUES (?, 'access', ?, ?, ?, ?, 0)
                """,
                (self._hash_secret(access_token), client_id, scope, resource, now + access_ttl_sec),
            )
            conn.execute(
                """
                INSERT INTO oauth_tokens (token_hash, token_type, client_id, scope, resource, expires_at, revoked)
                VALUES (?, 'refresh', ?, ?, ?, ?, 0)
                """,
                (self._hash_secret(refresh_token), client_id, scope, resource, now + refresh_ttl_sec),
            )
        return access_token, refresh_token, access_ttl_sec

    def verify_access_token(self, raw_token: str) -> OAuthToken | None:
        token_hash = self._hash_secret(raw_token)
        now = int(time.time())
        with self._session() as conn:
            row = conn.execute(
                """
                SELECT token_type, client_id, scope, resource, expires_at
                FROM oauth_tokens
                WHERE token_hash = ? AND token_type = 'access' AND revoked = 0 AND expires_at > ?
                """,
                (token_hash, now),
            ).fetchone()
        if row is None:
            return None
        return OAuthToken(
            token_type=row["token_type"],
            client_id=row["client_id"],
            scope=row["scope"],
            resource=row["resource"],
            expires_at=int(row["expires_at"]),
        )

    def rotate_refresh_token(
        self,
        raw_refresh_token: str,
        *,
        client_id: str,
        access_ttl_sec: int = ACCESS_TOKEN_TTL_SEC,
        refresh_ttl_sec: int = REFRESH_TOKEN_TTL_SEC,
    ) -> tuple[str, str, int, str] | None:
        """Atomically revoke old refresh token and mint a fresh pair. Returns (access, refresh, ttl, scope)."""
        token_hash = self._hash_secret(raw_refresh_token)
        now = int(time.time())
        new_access = secrets.token_urlsafe(32)
        new_refresh = secrets.token_urlsafe(40)
        with self._session(immediate=True) as conn:
            row = conn.execute(
                """
                SELECT client_id, scope, resource
                FROM oauth_tokens
                WHERE token_hash = ? AND token_type = 'refresh' AND revoked = 0 AND expires_at > ?
                """,
                (token_hash, now),
            ).fetchone()
            if row is None or row["client_id"] != client_id:
                return None
            updated = conn.execute(
                "UPDATE oauth_tokens SET revoked = 1 WHERE token_hash = ? AND revoked = 0",
                (token_hash,),
            ).rowcount
            if updated != 1:
                return None
            scope = row["scope"]
            resource = row["resource"]
            conn.execute(
                """
                INSERT INTO oauth_tokens (token_hash, token_type, client_id, scope, resource, expires_at, revoked)
                VALUES (?, 'access', ?, ?, ?, ?, 0)
                """,
                (self._hash_secret(new_access), client_id, scope, resource, now + access_ttl_sec),
            )
            conn.execute(
                """
                INSERT INTO oauth_tokens (token_hash, token_type, client_id, scope, resource, expires_at, revoked)
                VALUES (?, 'refresh', ?, ?, ?, ?, 0)
                """,
                (self._hash_secret(new_refresh), client_id, scope, resource, now + refresh_ttl_sec),
            )
            return new_access, new_refresh, access_ttl_sec, scope

    def revoke_token(self, raw_token: str, *, client_id: str | None = None) -> bool:
        token_hash = self._hash_secret(raw_token)
        with self._session(immediate=True) as conn:
            if client_id:
                cur = conn.execute(
                    "UPDATE oauth_tokens SET revoked = 1 WHERE token_hash = ? AND client_id = ?",
                    (token_hash, client_id),
                )
            else:
                cur = conn.execute(
                    "UPDATE oauth_tokens SET revoked = 1 WHERE token_hash = ?",
                    (token_hash,),
                )
            return cur.rowcount > 0

    def revoke_all_tokens(self) -> int:
        """Delete all active/stored OAuth tokens and pending auth codes."""
        with self._session(immediate=True) as conn:
            t_count = conn.execute("DELETE FROM oauth_tokens").rowcount
            conn.execute("DELETE FROM oauth_codes")
            return t_count
