import asyncio

import pytest

from glpi_mcp.config import Settings
from glpi_mcp.server import build_server

ADMIN_ONLY = {"glpi_search", "get_item", "list_search_options", "find_user", "get_user_overview",
              "get_asset", "search_assets", "create_ticket", "update_ticket", "add_followup",
              "add_solution", "attach_document", "update_asset", "assign_ticket", "add_task"}


def biz(**kw):
    return Settings(url="https://g.test", user_token="u", app_token="a", profile="business",
                    redact_salt="s", _env_file=None, **kw)


def test_business_toolset_is_metadata_only():
    names = {t.name for t in asyncio.run(build_server(biz()).list_tools())}
    assert not (names & ADMIN_ONLY)
    assert {"search_tickets", "get_ticket", "ticket_stats", "backlog_summary", "overdue_tickets"} <= names


def test_guard_scrubs_every_result_and_is_fail_closed():
    mcp = build_server(biz())

    @mcp.tool()
    def leaky() -> str:
        return '{"title": "сервер 10.9.15.4, пароль: Abc12345!", "owner": "i.n@corp.example.com"}'

    @mcp.tool()
    def plain() -> str:
        return "дивись https://x.example.com/a?token=zzz"

    for name, bad in (("leaky", ("10.9.15.4", "Abc12345", "corp.example")), ("plain", ("example.com", "zzz"))):
        res = asyncio.run(mcp.call_tool(name, {}))
        text = str(res)
        assert not any(b in text for b in bad), text

    class Boom:  # a non-text block must be blocked, not passed through
        pass

    from glpi_mcp.guard import _scrub_result
    with pytest.raises(RuntimeError):
        _scrub_result(mcp._redactor, [Boom()])


def test_hidden_names_option():
    from glpi_mcp.context import NAME_STYLE, _fmt_name
    NAME_STYLE.update(login=False, hide=True, pseudo=lambda uid: f"Співробітник {uid}")
    try:
        assert _fmt_name(5, "Іван", "Петренко", "ip@corp.com") == "Співробітник 5"
        NAME_STYLE.update(hide=False)
        assert _fmt_name(5, "Іван", "Петренко", "ip@corp.com") == "Іван Петренко"
        assert "@" not in _fmt_name(5, None, None, "ip@corp.com")
    finally:
        NAME_STYLE.update(login=True, hide=False)
