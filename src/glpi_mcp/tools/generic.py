from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from ..context import Ctx
from ..formatting import clean_obj, dump
from .tickets import RO


def register(mcp: FastMCP, c: Ctx) -> None:
    api = c.api

    @mcp.tool(annotations=RO)
    def list_search_options(itemtype: str) -> str:
        """Search-field ids for any GLPI itemtype (e.g. Ticket, Computer, User) — use to build glpi_search criteria."""
        raw = api.list_search_options(itemtype)
        out = {k: {"name": v.get("name"), "uid": v.get("uid"), "datatype": v.get("datatype")}
               for k, v in raw.items() if isinstance(v, dict) and "name" in v}
        return dump(out)

    @mcp.tool(annotations=RO)
    def glpi_search(itemtype: str, criteria: list[dict] | None = None,
                    columns: list[int] | None = None, limit: int = 20, start: int = 0,
                    sort: int | None = None, order: str = "ASC") -> str:
        """Raw GLPI search on any itemtype. criteria items: {link:'AND'|'OR', field:<id>,
        searchtype:'contains'|'equals'|'morethan'|'lessthan', value:<v>}. columns = field ids to return."""
        res = api.search(itemtype, criteria or [], columns or [], start=start, limit=min(limit, 50),
                         sort=sort, order=order)
        return dump({"total": res.get("totalcount", 0), "rows": clean_obj(res.get("data", []), 500)})

    @mcp.tool(annotations=RO)
    def get_item(itemtype: str, item_id: int) -> str:
        """Fetch one item of any itemtype with dropdowns expanded."""
        return dump(clean_obj(api.get_item(itemtype, item_id, expand_dropdowns="true"), 2000))
