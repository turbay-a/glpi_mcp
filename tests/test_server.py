import asyncio
import json

import httpx

from glpi_mcp.config import Settings
from glpi_mcp.legacy import GlpiError, LegacyClient
from glpi_mcp.server import build_server

import pytest


def settings(**kw):
    return Settings(url="https://g.test", user_token="u", app_token="a", _env_file=None, **kw)


def client(handler, **kw):
    return LegacyClient(settings(**kw), transport=httpx.MockTransport(handler))


def test_session_cached_and_retry_on_expired():
    calls = {"init": 0, "get": 0}

    def h(req: httpx.Request):
        if req.url.path.endswith("initSession"):
            calls["init"] += 1
            return httpx.Response(200, json={"session_token": f"s{calls['init']}"})
        calls["get"] += 1
        if req.headers["Session-Token"] == "s1":
            return httpx.Response(401, json=["ERROR_SESSION_TOKEN_INVALID", "bad"])
        return httpx.Response(200, json={"id": 5})

    c = client(h, active_entities="default")
    assert c.get_item("Ticket", 5) == {"id": 5}
    assert calls == {"init": 2, "get": 2}
    c.get_item("Ticket", 5)
    assert calls["init"] == 2


def test_error_message():
    def h(req):
        if req.url.path.endswith("initSession"):
            return httpx.Response(200, json={"session_token": "s"})
        return httpx.Response(400, json=["ERROR_GLPI_ADD", "nope"])

    with pytest.raises(GlpiError, match="ERROR_GLPI_ADD"):
        client(h).create("Ticket", {"name": "x"})


def test_search_params_and_upload_shape():
    seen = []

    def h(req: httpx.Request):
        if req.url.path.endswith("initSession"):
            return httpx.Response(200, json={"session_token": "s"})
        seen.append(req)
        return httpx.Response(200, json={"id": 9, "data": [], "totalcount": 0})

    c = client(h, active_entities="default")
    c.search("Ticket", [{"link": "AND", "field": 12, "searchtype": "equals", "value": 1}], [2, 1], limit=10)
    q = dict(seen[0].url.params)
    assert q["criteria[0][field]"] == "12" and q["forcedisplay[1]"] == "1" and q["range"] == "0-9"
    c.upload_document(3, "a.txt", b"hi", "text/plain")
    body = seen[1].content
    assert b"uploadManifest" in body and b'name="filename[0]"' in body
    assert json.loads(seen[2].content)["input"]["itemtype"] == "Ticket"


def names(s):
    return {t.name for t in asyncio.run(build_server(s).list_tools())}


def test_read_only_hides_write_tools_and_no_delete():
    full, ro = names(settings()), names(settings(read_only=True))
    assert {"create_ticket", "add_solution", "update_asset"} <= full
    assert not ({"create_ticket", "add_solution", "update_asset", "attach_document"} & ro)
    assert {"search_tickets", "get_ticket", "ticket_stats"} <= ro
    assert not any("delete" in n for n in full)


def test_session_widened_to_all_entities():
    seen = []

    def h(req: httpx.Request):
        seen.append((req.url.path, req.content))
        if req.url.path.endswith("initSession"):
            return httpx.Response(200, json={"session_token": "s"})
        return httpx.Response(200, json={"id": 1})

    client(h).get_item("Ticket", 1)
    path, body = seen[1]
    assert path.endswith("changeActiveEntities")
    assert json.loads(body) == {"entities_id": "all", "is_recursive": True}
