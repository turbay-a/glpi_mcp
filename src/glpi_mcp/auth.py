"""Bearer-token authentication for the HTTP transport.

* Tokens are configured as `name:token` or `name:sha256:<hex>` (`GLPI_MCP_TOKENS`, comma separated).
  Only the SHA-256 is needed on the server, so a leaked .env does not reveal usable tokens.
* Comparison is constant-time and always walks every configured token.
* Failed attempts are counted per client address; after the limit the address gets 429 for a minute.
* The token name (never the token) is put in a ContextVar and shows up in the audit log.
* Only the `Authorization: Bearer` header is accepted, never a query string (URLs end up in logs).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
from dataclasses import dataclass

from .security import RateLimiter, current_client

log = logging.getLogger("glpi_mcp.audit")

MIN_TOKEN_LEN = 32
MAX_HEADER_TOKEN = 512
_NAME = re.compile(r"[A-Za-z0-9_.-]{1,40}")


@dataclass(frozen=True)
class TokenEntry:
    name: str
    digest: bytes  # sha256 of the token


def _sha(token: str) -> bytes:
    return hashlib.sha256(token.encode()).digest()


def generate_token() -> tuple[str, str]:
    """New random token and the sha256 hex to store on the server."""
    token = "glpi_mcp_" + secrets.token_urlsafe(32)
    return token, _sha(token).hex()


def parse_tokens(spec: str) -> list[TokenEntry]:
    entries: list[TokenEntry] = []
    for raw in (x.strip() for x in spec.split(",")):
        if not raw:
            continue
        name, sep, tok = raw.partition(":")
        if not sep or not _NAME.fullmatch(name):
            raise ValueError("GLPI_MCP_TOKENS: each item must look like name:token (name: letters, digits, _ . -)")
        if tok.startswith("sha256:"):
            try:
                digest = bytes.fromhex(tok[7:])
            except ValueError:
                raise ValueError(f"GLPI_MCP_TOKENS: bad sha256 for {name!r}") from None
            if len(digest) != 32:
                raise ValueError(f"GLPI_MCP_TOKENS: sha256 for {name!r} must be 64 hex characters")
        else:
            if len(tok) < MIN_TOKEN_LEN:
                raise ValueError(f"GLPI_MCP_TOKENS: token {name!r} is shorter than {MIN_TOKEN_LEN} characters "
                                 f"(generate one with `glpi-mcp token`)")
            digest = _sha(tok)
        if any(e.name == name for e in entries):
            raise ValueError(f"GLPI_MCP_TOKENS: duplicate name {name!r}")
        entries.append(TokenEntry(name, digest))
    return entries


def match_token(entries: list[TokenEntry], presented: str) -> str | None:
    """Name of the matching token or None. Constant time, no early exit."""
    d = _sha(presented)
    found = None
    for e in entries:
        if hmac.compare_digest(e.digest, d):
            found = e.name
    return found


class BearerAuthMiddleware:
    """Pure ASGI middleware: every HTTP request needs a valid bearer token (except GET /healthz)."""

    def __init__(self, app, tokens: list[TokenEntry], fail_limit: int = 10, window: float = 60.0):
        if not tokens:
            raise ValueError("no tokens configured")  # fail closed: never run an open server by accident
        self.app, self.tokens = app, tokens
        self._fails = RateLimiter(fail_limit, window)

    @staticmethod
    async def _reply(send, status: int, body: dict, extra: list[tuple[bytes, bytes]] | None = None) -> None:
        data = json.dumps(body).encode()
        await send({"type": "http.response.start", "status": status,
                    "headers": [(b"content-type", b"application/json"),
                                (b"content-length", str(len(data)).encode()),
                                (b"cache-control", b"no-store")] + (extra or [])})
        await send({"type": "http.response.body", "body": data})

    async def __call__(self, scope, receive, send):
        if scope["type"] == "lifespan":
            return await self.app(scope, receive, send)
        if scope["type"] != "http":
            return  # websockets etc. are not part of MCP: drop
        if scope["method"] == "GET" and scope["path"] == "/healthz":
            return await self._reply(send, 200, {"status": "ok"})

        ip = (scope.get("client") or ("?", 0))[0]
        if self._fails.full(ip):
            log.warning("auth ip=%s BLOCKED (too many failures)", ip)
            return await self._reply(send, 429, {"error": "too_many_failures"},
                                     [(b"retry-after", str(self._fails.retry_after(ip)).encode())])

        header = ""
        for k, v in scope.get("headers", []):
            if k == b"authorization":
                header = v.decode("latin-1")
                break
        scheme, _, presented = header.partition(" ")
        name = None
        if scheme.lower() == "bearer" and presented and len(presented) <= MAX_HEADER_TOKEN:
            name = match_token(self.tokens, presented.strip())
        if name is None:
            self._fails.hit(ip)
            log.warning("auth ip=%s DENIED (%s)", ip, "no token" if not header else "bad token")
            return await self._reply(send, 401, {"error": "unauthorized"},
                                     [(b"www-authenticate", b'Bearer realm="glpi-mcp"')])

        tok = current_client.set(name)
        try:
            await self.app(scope, receive, send)
        finally:
            current_client.reset(tok)
