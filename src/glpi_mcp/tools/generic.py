from __future__ import annotations

import re
from typing import Any, Literal

from mcp.server.fastmcp import FastMCP

from ..context import Ctx
from ..formatting import clean_obj, dump
from .tickets import RO


# Itemtypes that hold credentials or the server's own configuration. Generic tools never touch them;
# users are reachable through find_user / get_user_overview, which return no secrets.
DENIED = {
    "config", "authldap", "authmail", "mailcollector", "oauthclient", "apiclient", "plugin", "user",
    "useremail", "webhook", "notificationmailingsetting", "personaltoken", "queuednotification",
    "crontask", "session", "profile", "profile_user", "authldapreplicate", "rule", "ruleright",
}
_SECRET_KEY = re.compile(r"(?i)pass(?:word|wd)?|token|secret|api_?key|private|cookie|salt|hash|credential")


def check_itemtype(itemtype: str) -> str:
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", itemtype or ""):
        raise ValueError("Invalid itemtype")
    if itemtype.lower() in DENIED:
        raise ValueError(f"Itemtype {itemtype} is not available through generic tools (credentials/config)")
    return itemtype


def strip_secrets(obj: Any) -> Any:
    """Blank every value whose key looks like a credential, at any depth."""
    if isinstance(obj, dict):
        return {k: ("[hidden]" if isinstance(k, str) and _SECRET_KEY.search(k) and v else strip_secrets(v))
                for k, v in obj.items()}
    if isinstance(obj, list):
        return [strip_secrets(v) for v in obj]
    return obj


def register(mcp: FastMCP, c: Ctx) -> None:
    api = c.api

    @mcp.tool(annotations=RO)
    def list_search_options(itemtype: str) -> str:
        """Search-field ids for any GLPI itemtype (e.g. Ticket, Computer, User) — use to build glpi_search criteria."""
        raw = api.list_search_options(check_itemtype(itemtype))
        out = {k: {"name": v.get("name"), "uid": v.get("uid"), "datatype": v.get("datatype")}
               for k, v in raw.items() if isinstance(v, dict) and "name" in v}
        return dump(out)

    @mcp.tool(annotations=RO)
    def glpi_search(itemtype: str, criteria: list[dict] | None = None,
                    columns: list[int] | None = None, limit: int = 20, start: int = 0,
                    sort: int | None = None, order: Literal["ASC", "DESC"] = "ASC") -> str:
        """Raw GLPI search on any itemtype. criteria items: {link:'AND'|'OR', field:<id>,
        searchtype:'contains'|'equals'|'morethan'|'lessthan', value:<v>}. columns = field ids to return."""
        res = api.search(check_itemtype(itemtype), criteria or [], columns or [], start=max(0, start),
                         limit=max(1, min(limit, 50)), sort=sort, order=order)
        return dump({"total": res.get("totalcount", 0), "rows": clean_obj(res.get("data", []), 500)})

    @mcp.tool(annotations=RO)
    def get_item(itemtype: str, item_id: int) -> str:
        """Fetch one item of any itemtype with dropdowns expanded."""
        item = api.get_item(check_itemtype(itemtype), item_id, expand_dropdowns="true")
        return dump(clean_obj(strip_secrets(item), 2000))
