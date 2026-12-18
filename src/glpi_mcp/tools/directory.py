from __future__ import annotations

from mcp.server.fastmcp import FastMCP

from ..context import (ASSET_COLS, ASSET_LABELS, ASSET_TYPES, TICKET_COLS, TICKET_LABELS,
                       USER_LABELS, Ctx, label_rows, resolve_users)
from ..formatting import clean_obj, dump
from .tickets import RO

USER_COLS = [2, 1, 9, 34, 5, 8]  # id, login, firstname, realname, email, active


def register(mcp: FastMCP, c: Ctx) -> None:
    api = c.api

    @mcp.tool(annotations=RO)
    def find_user(query: str, limit: int = 10) -> str:
        """Find users by email, login, first or last name (substring match). Returns id, login, names, email."""
        crit = [{"link": "OR" if i else "AND", "field": f, "searchtype": "contains", "value": query}
                for i, f in enumerate([5, 1, 34, 9])]
        res = api.search("User", crit, USER_COLS, limit=min(limit, 50), sort=1, order="ASC", uid_cols=False)
        return dump({"total": res.get("totalcount", 0),
                     "users": clean_obj(label_rows(res.get("data", []), USER_LABELS), 200)})

    @mcp.tool(annotations=RO)
    def get_user_overview(user_id: int) -> str:
        """User profile with real entity name (GET /User/{id}, not the unreliable search value),
        groups, open tickets as requester and assigned assets."""
        u = api.get_item("User", user_id, expand_dropdowns="true")
        out: dict = {"user": clean_obj({k: u.get(k) for k in
                     ("id", "name", "firstname", "realname", "phone", "mobile", "is_active",
                      "entities_id", "locations_id", "usertitles_id", "comment")}, 300)}
        email_rows = api.get_subitems("User", user_id, "UserEmail")
        out["emails"] = [e.get("email") for e in email_rows]
        out["groups"] = clean_obj(api.get_subitems("User", user_id, "Group_User", expand_dropdowns="true"), 200)
        crit = [{"link": "AND", "field": 4, "searchtype": "equals", "value": user_id},
                {"link": "AND", "field": 12, "searchtype": "equals", "value": "notclosed"}]
        t = api.search("Ticket", crit, TICKET_COLS, limit=20, sort=19, uid_cols=False)
        out["open_tickets"] = {"total": t.get("totalcount", 0),
                               "items": clean_obj(resolve_users(api, label_rows(t.get("data", []), TICKET_LABELS)), 200)}
        assets = {}
        for it in ASSET_TYPES[:5]:
            r = api.search(it, [{"link": "AND", "field": 70, "searchtype": "equals", "value": user_id}],
                           ASSET_COLS, limit=20, uid_cols=False)
            if r.get("totalcount"):
                assets[it] = clean_obj(label_rows(r.get("data", []), ASSET_LABELS), 200)
        out["assets"] = assets
        return dump(out)

    @mcp.tool(annotations=RO)
    def list_entities(name_contains: str = "") -> str:
        """Entities (organizations) with full path (id, completename, level)."""
        rows = api.list_items("Entity", range="0-499")
        return dump([{"id": r["id"], "name": r.get("completename"), "level": r.get("level")}
                     for r in rows if name_contains.lower() in str(r.get("completename", "")).lower()])

    @mcp.tool(annotations=RO)
    def list_groups(name_contains: str = "") -> str:
        """User groups (id, completename)."""
        rows = api.list_items("Group", range="0-499")
        return dump([{"id": r["id"], "name": r.get("completename")}
                     for r in rows if name_contains.lower() in str(r.get("completename", "")).lower()])
