"""Client for GLPI legacy REST API (apirest.php). One cached session per process.

There is deliberately no delete method.
"""
from __future__ import annotations

import json
import threading
from typing import Any

import httpx

from .config import Settings


class GlpiError(Exception):
    pass


class LegacyClient:
    def __init__(self, settings: Settings, transport: httpx.BaseTransport | None = None):
        self.s = settings
        self._http = httpx.Client(
            timeout=settings.timeout, verify=settings.verify_ssl, transport=transport
        )
        self._session: str | None = None
        self._lock = threading.Lock()

    # -- session -----------------------------------------------------------
    def _app_headers(self) -> dict[str, str]:
        return {"App-Token": self.s.app_token} if self.s.app_token else {}

    def _init_session(self) -> str:
        r = self._http.get(
            f"{self.s.legacy_base}/initSession",
            headers={**self._app_headers(), "Authorization": f"user_token {self.s.user_token}"},
        )
        self._raise(r)
        token = r.json()["session_token"]
        # The default active entity of the API user may be a small subtree even when the profile
        # sees more; widen the session (session-level only, changes no data).
        ent = self.s.active_entities.strip().lower()
        if ent != "default":
            eid: Any = "all" if ent == "all" else int(ent)
            rr = self._http.post(
                f"{self.s.legacy_base}/changeActiveEntities",
                headers={**self._app_headers(), "Session-Token": token},
                json={"entities_id": eid, "is_recursive": True},
            )
            self._raise(rr)
        return token

    def _headers(self) -> dict[str, str]:
        with self._lock:
            if not self._session:
                self._session = self._init_session()
            return {**self._app_headers(), "Session-Token": self._session}

    def close(self) -> None:
        if self._session:
            try:
                self._http.get(f"{self.s.legacy_base}/killSession", headers=self._headers())
            except Exception:
                pass
            self._session = None
        self._http.close()

    # -- low level ---------------------------------------------------------
    @staticmethod
    def _raise(r: httpx.Response) -> None:
        if r.status_code < 400:
            return
        try:
            body = r.json()
        except ValueError:
            body = r.text
        if isinstance(body, list) and body:
            raise GlpiError(f"GLPI {r.status_code} {body[0]}: {body[1] if len(body) > 1 else ''}")
        raise GlpiError(f"GLPI {r.status_code}: {str(body)[:500]}")

    def _request(self, method: str, path: str, **kw: Any) -> Any:
        extra = kw.pop("headers", {})
        for attempt in (0, 1):
            headers = {**self._headers(), **extra}
            r = self._http.request(method, f"{self.s.legacy_base}/{path.lstrip('/')}", headers=headers, **kw)
            if r.status_code == 401 and attempt == 0 and "SESSION_TOKEN" in r.text:
                with self._lock:
                    self._session = None
                continue
            self._raise(r)
            if not r.content:
                return None
            try:
                return r.json()
            except ValueError:
                return r.text
        raise GlpiError("unreachable")

    # -- operations --------------------------------------------------------
    def get_item(self, itemtype: str, item_id: int, **params: Any) -> dict:
        return self._request("GET", f"{itemtype}/{item_id}", params=params)

    def get_subitems(self, itemtype: str, item_id: int, sub: str, **params: Any) -> list:
        params.setdefault("range", "0-199")
        res = self._request("GET", f"{itemtype}/{item_id}/{sub}", params=params)
        return res if isinstance(res, list) else []

    def list_items(self, itemtype: str, **params: Any) -> list:
        params.setdefault("range", "0-199")
        res = self._request("GET", itemtype, params=params)
        return res if isinstance(res, list) else []

    def list_search_options(self, itemtype: str) -> dict:
        return self._request("GET", f"listSearchOptions/{itemtype}")

    def search(
        self,
        itemtype: str,
        criteria: list[dict] | None = None,
        forcedisplay: list[int] | None = None,
        start: int = 0,
        limit: int = 20,
        sort: int | None = None,
        order: str = "DESC",
        uid_cols: bool = True,
    ) -> dict:
        p: dict[str, Any] = {"range": f"{start}-{start + limit - 1}", "order": order}
        if uid_cols:
            p["uid_cols"] = 1
        if sort is not None:
            p["sort"] = sort
        for i, c in enumerate(criteria or []):
            for k, v in c.items():
                if k == "criteria":
                    for j, sc in enumerate(v):
                        for sk, sv in sc.items():
                            p[f"criteria[{i}][criteria][{j}][{sk}]"] = sv
                else:
                    p[f"criteria[{i}][{k}]"] = v
        for i, f in enumerate(forcedisplay or []):
            p[f"forcedisplay[{i}]"] = f
        return self._request("GET", f"search/{itemtype}", params=p)

    def create(self, itemtype: str, data: dict) -> dict:
        return self._request("POST", itemtype, json={"input": data})

    def update(self, itemtype: str, item_id: int, data: dict) -> Any:
        return self._request("PUT", f"{itemtype}/{item_id}", json={"input": data})

    def upload_document(self, ticket_id: int, filename: str, data: bytes, mime: str) -> int:
        manifest = json.dumps({"input": {"name": filename, "_filename": [filename]}})
        doc = self._request(
            "POST",
            "Document",
            files={
                "uploadManifest": (None, manifest, "application/json"),
                "filename[0]": (filename, data, mime),
            },
        )
        doc_id = doc["id"]
        self._request(
            "POST",
            "Document_Item",
            json={"input": {"documents_id": doc_id, "itemtype": "Ticket", "items_id": ticket_id}},
        )
        return doc_id
