"""Security regression tests: redaction bypasses, ReDoS, auth, input validation, file access."""
import asyncio
import time

import httpx
import pytest

from glpi_mcp.auth import BearerAuthMiddleware, generate_token, match_token, parse_tokens
from glpi_mcp.legacy import GlpiError, LegacyClient
from glpi_mcp.redact import MAX_CHARS, Redactor, RedactionError
from glpi_mcp.security import RateLimiter, current_client, public_error
from glpi_mcp.tools.generic import check_itemtype, strip_secrets
from glpi_mcp.tools.tickets import _unsafe_business_query

R = Redactor("salt")

# --- redaction bypass attempts -------------------------------------------------------------
BYPASS = [
    ("сервер 010.001.002.003 тут", "010.001"),              # leading zeros fooled ipaddress()
    ("сервер 10.1\u200b.2.3 тут", "10.1"),                  # zero-width space inside the address
    ("паро\u200bль: Secr3tPass! х", "Secr3t"),              # invisible char inside the keyword
    ("сервер １０.１.２.３ тут", "１０"),                    # fullwidth digits
    ("сервер ١٠.١.٢.٣ тут", "٣"),                           # Arabic-Indic digits
    ("сервер 10[.]1[.]2[.]3", "10[.]"),                     # defanged
    ("хост db.corp[.]local", "corp"),
    ("пишіть bob [at] corp [dot] com", "bob"),
    ("hxxps://secret.example[.]com/x", "secret"),
    ('пароль "Qwerty123!"', "Qwerty"),                      # quoted
    ('{"password":"Qq1!aaaaaa","token":"abcDEF123456"}', "Qq1!"),
    ("пароль для входу: Aa1!bbbb2", "Aa1!"),
    ("password is Aa1!bbbb2xyz", "Aa1!"),
    ("новий пароль на Aa1!bbbb2xyz", "Aa1!"),
    ("ssh user@srv -p 2222", "2222"),
    ("ok\U000E0049\U000E0067 текст", "\U000E0049"),         # Unicode tag characters (hidden instructions)
    ("a\x1b[31mred", "\x1b"),                               # terminal escapes
]


@pytest.mark.parametrize("text,leak", BYPASS)
def test_bypass_closed(text, leak):
    out = R.scrub(text)
    assert leak not in out, out
    assert R.scrub(out) == out  # still idempotent


def test_plain_text_survives_normalization():
    t = "Принтер у кабінеті 12 не друкує з 14:30, версія 2.4.1"
    assert R.scrub(t) == t


def test_same_ip_same_tag_in_any_spelling():
    a = R.scrub("10.1.2.3")
    assert a == R.scrub("010.001.002.003") == R.scrub("10[.]1[.]2[.]3") == R.scrub("１０.１.２.３")


# --- denial of service ---------------------------------------------------------------------
PATHOLOGICAL = ["a1" * 20000, "ab-1" * 5000, "1." * 10000, "1" * 20000, " " * 60000, "." * 30000,
                "-".join(["abc"] * 8000), "a." * 10000 + "@", "( ." * 8000, "\u200b" * 30000, "[" * 30000]


@pytest.mark.parametrize("text", PATHOLOGICAL, ids=lambda t: repr(t[:8]))
def test_no_catastrophic_backtracking(text):
    t0 = time.time()
    R.scrub(text)
    assert time.time() - t0 < 2.0


def test_huge_input_is_cut_not_returned():
    secret_tail = "x " * (MAX_CHARS // 2) + "ПАРОЛЬ-ХВІСТ-10.9.8.7"
    out = R.scrub(secret_tail)
    assert "10.9.8.7" not in out and len(out) <= MAX_CHARS + 10


def test_timeout_fails_closed():
    with pytest.raises(RedactionError):
        R.scrub("a1" * 20000, budget=0.0)


# --- untrusted-input checks on tool arguments -----------------------------------------------
@pytest.mark.parametrize("q", ["192.168.1", "пароль: a", "bob@corp", "http://x", "ab", "x" * 61, "id 123456",
                               "a/b", "token=abc"])
def test_business_search_blocks_oracle_queries(q):
    assert _unsafe_business_query(q, R)


@pytest.mark.parametrize("q", ["принтер", "не працює VPN", "облікові-записи 12"])
def test_business_search_allows_plain_words(q):
    assert _unsafe_business_query(q, R) is None


@pytest.mark.parametrize("bad", ["../etc/passwd", "Ticket/1", "Ticket?x=1", "Ticket#", "", "1Ticket", "A" * 80,
                                 "Config", "User", "AuthLDAP", "apiclient"])
def test_generic_itemtype_rejected(bad):
    with pytest.raises(ValueError):
        check_itemtype(bad)


def test_generic_allows_normal_types():
    assert check_itemtype("Computer") == "Computer"


def test_secret_fields_stripped():
    out = strip_secrets({"name": "x", "api_token": "abc", "nested": [{"Password": "p", "ok": 1}], "smtp_passwd": ""})
    assert out["api_token"] == "[hidden]" and out["nested"][0]["Password"] == "[hidden]"
    assert out["name"] == "x" and out["nested"][0]["ok"] == 1


def _client(handler):
    from glpi_mcp.config import Settings
    s = Settings(url="https://glpi.test", user_token="u", app_token="a", active_entities="default")
    return LegacyClient(s, transport=httpx.MockTransport(handler))


def test_legacy_client_validates_names_ids_and_criteria_keys():
    seen = []

    def handler(req: httpx.Request):
        seen.append(str(req.url))
        if req.url.path.endswith("initSession"):
            return httpx.Response(200, json={"session_token": "t"})
        return httpx.Response(200, json=[])

    c = _client(handler)
    for call in (lambda: c.get_item("../User", 1), lambda: c.get_item("Ticket", "1/../2"),
                 lambda: c.get_item("Ticket", -1), lambda: c.get_subitems("Ticket", 1, "a/b"),
                 lambda: c.search("Ticket", [{"field": 1, "value": "x", "evil": "y"}]),
                 lambda: c.search("Ticket", [{"field": 1, "value": "x"}], forcedisplay=["1&x=2"])):
        with pytest.raises(GlpiError):
            call()
    assert not any("%2E%2E" in u or "evil" in u for u in seen)


def test_search_range_is_clamped():
    got = {}

    def handler(req: httpx.Request):
        if req.url.path.endswith("initSession"):
            return httpx.Response(200, json={"session_token": "t"})
        got["range"] = req.url.params["range"]
        return httpx.Response(200, json={"data": [], "totalcount": 0})

    c = _client(handler)
    c.search("Ticket", [], [1], start=-5, limit=10**9)
    assert got["range"] == "0-999"
    c.search("Ticket", [], [1], start=0, limit=-3)
    assert got["range"] == "0-0"


# --- errors never carry raw internals -------------------------------------------------------
def test_public_error_hides_details():
    assert "internal" not in public_error(RuntimeError("connect to https://internal.corp.local failed"))
    assert "ERROR_ITEM_NOT_FOUND" in public_error(GlpiError("GLPI 404 ERROR_ITEM_NOT_FOUND: Item not found"))


def test_guard_hides_raw_exception_and_applies_rate_limit():
    from glpi_mcp.guard import GuardedFastMCP
    g = GuardedFastMCP("t", redactor=R, rate_limit=2)

    @g.tool()
    def boom() -> str:
        raise RuntimeError("cannot reach https://internal.corp.local:8443 with token abcdef")

    @g.tool()
    def ok() -> str:
        return "сервер 10.1.2.3"

    async def run():
        with pytest.raises(RuntimeError) as e:
            await g.call_tool("boom", {})
        assert "internal" not in str(e.value) and "abcdef" not in str(e.value)
        res = await g.call_tool("ok", {})
        assert "10.1.2.3" not in str(res)
        with pytest.raises(RuntimeError, match="Забагато"):
            await g.call_tool("ok", {})

    asyncio.run(run())


def test_rate_limiter_window():
    rl = RateLimiter(2, window=0.2)
    assert rl.allow("a") and rl.allow("a") and not rl.allow("a") and rl.allow("b")
    time.sleep(0.25)
    assert rl.allow("a")


# --- bearer auth ----------------------------------------------------------------------------
def test_token_parsing_rules():
    token, digest = generate_token()
    es = parse_tokens(f"a:{token}, b:sha256:{digest}")
    assert [e.name for e in es] == ["a", "b"]
    assert match_token(es, token) in ("a", "b")
    assert match_token(es, token + "x") is None and match_token(es, "") is None
    for bad in ("a:short", "nocolon", "a:sha256:zz", f"a:{token},a:{token}", "bad name:" + token, "a:sha256:ab"):
        with pytest.raises(ValueError):
            parse_tokens(bad)
    assert parse_tokens("") == []


def test_middleware_refuses_to_run_without_tokens():
    with pytest.raises(ValueError):
        BearerAuthMiddleware(lambda *a: None, [])


def _app_and_client(fail_limit=4):
    seen = []

    async def inner(scope, receive, send):
        if scope["type"] == "lifespan":
            return
        seen.append(current_client.get())
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"ok"})

    token, digest = generate_token()
    app = BearerAuthMiddleware(inner, parse_tokens(f"boss:sha256:{digest}"), fail_limit=fail_limit)
    client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")
    return token, client, seen


def test_http_auth_flow():
    token, client, seen = _app_and_client()

    async def run():
        assert (await client.post("/mcp")).status_code == 401
        r = await client.post("/mcp", headers={"Authorization": "Bearer wrong"})
        assert r.status_code == 401 and "Bearer" in r.headers["www-authenticate"]
        assert (await client.post(f"/mcp?access_token={token}")).status_code == 401  # query string is ignored
        assert (await client.post("/mcp", headers={"Authorization": f"Basic {token}"})).status_code == 401
        assert (await client.get("/healthz")).status_code == 200
        r = await client.post("/mcp", headers={"Authorization": f"bearer {token}"})
        assert r.status_code == 429  # 4 failures above locked this address out
        assert seen == []

    asyncio.run(run())


def test_http_valid_token_sets_client_name():
    token, client, seen = _app_and_client(fail_limit=10)

    async def run():
        r = await client.post("/mcp", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 200 and seen == ["boss"]
        assert current_client.get() == "stdio"  # identity does not leak out of the request

    asyncio.run(run())


# --- file upload ---------------------------------------------------------------------------
def test_attach_document_is_confined(tmp_path):
    from glpi_mcp.config import Settings
    from glpi_mcp.context import Ctx
    from glpi_mcp.tools import tickets
    from mcp.server.fastmcp import FastMCP

    (tmp_path / "up").mkdir()
    (tmp_path / "up" / "ok.txt").write_text("hi")
    (tmp_path / "secret.txt").write_text("nope")
    (tmp_path / "up" / "link").symlink_to(tmp_path / "secret.txt")

    sent = []

    class Api:
        def upload_document(self, tid, name, data, mime):
            sent.append(name)
            return 1

    def build(upload_dir):
        s = Settings(url="https://g", user_token="u", upload_dir=upload_dir)
        m = FastMCP("t")
        tickets.register(m, Ctx(s, Api(), None))
        return m

    assert "attach_document" not in {t.name for t in asyncio.run(build("").list_tools())}  # off by default
    m = build(str(tmp_path / "up"))

    async def call(path):
        res = await m.call_tool("attach_document", {"ticket_id": 1, "file_path": path})
        return str(res)

    assert "document_id" in asyncio.run(call("ok.txt"))
    for bad in ("../secret.txt", "link", "/etc/passwd", str(tmp_path / "secret.txt")):
        assert "inside the upload folder" in asyncio.run(call(bad)), bad
    assert sent == ["ok.txt"]
