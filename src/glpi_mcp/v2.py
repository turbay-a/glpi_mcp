"""Optional client for GLPI 12 high-level API (api.php, OAuth2 password grant).

Experimental: endpoint paths must be verified against {GLPI_URL}/api.php/doc.json
of the target instance. Every caller must fall back to the legacy client on failure.
"""
from __future__ import annotations

import time
from typing import Any

import httpx

from .config import Settings


class V2Client:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None):
        self.s = settings
        self._http = httpx.Client(timeout=settings.timeout, verify=settings.verify_ssl, transport=transport)
        self._token: str | None = None
        self._expires = 0.0

    def _auth(self) -> str:
        if self._token and time.time() < self._expires - 30:
            return self._token
        r = self._http.post(
            f"{self.s.v2_base}/token",
            data={
                "grant_type": "password",
                "client_id": self.s.oauth_client_id,
                "client_secret": self.s.oauth_client_secret,
                "username": self.s.username,
                "password": self.s.password,
                "scope": "api",
            },
        )
        r.raise_for_status()
        j = r.json()
        self._token = j["access_token"]
        self._expires = time.time() + int(j.get("expires_in", 3600))
        return self._token

    def get(self, path: str, **params: Any) -> Any:
        r = self._http.get(
            f"{self.s.v2_base}/{path.lstrip('/')}",
            params=params,
            headers={"Authorization": f"Bearer {self._auth()}", "Accept": "application/json"},
        )
        r.raise_for_status()
        return r.json()

    def ticket_timeline(self, ticket_id: int) -> Any:
        return self.get(f"v2/Assistance/Ticket/{ticket_id}/Timeline")
