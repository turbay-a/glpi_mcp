from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Literal

from mcp.server.fastmcp import FastMCP

from ..context import TICKET_COLS, TICKET_LABELS, Ctx, label_rows, resolve_users, search_all
from ..formatting import clean, dump
from .tickets import RO

REP_COLS = [2, 12, 7, 5, 80, 14, 15]
REP_LABELS = {2: "id", 12: "status", 7: "category", 5: "assignee", 80: "entity", 14: "type", 15: "opened"}


def _rows(rows, api=None):
    out = label_rows(rows, REP_LABELS)
    return resolve_users(api, out) if api else out


def _g(row: dict, key: str):
    return row.get(key)


def register(mcp: FastMCP, c: Ctx) -> None:
    api = c.api

    @mcp.tool(annotations=RO)
    def ticket_stats(date_from: str, date_to: str,
                     group_by: Literal["status", "category", "assignee", "entity", "type"] = "status",
                     entity_id: int | None = None) -> str:
        """Count tickets opened between date_from and date_to (YYYY-MM-DD) grouped by a dimension.
        Aggregated client-side over up to 2000 tickets; 'truncated' flags a larger set."""
        crit = [{"link": "AND", "field": 15, "searchtype": "morethan", "value": f"{date_from} 00:00:00"},
                {"link": "AND", "field": 15, "searchtype": "lessthan", "value": f"{date_to} 23:59:59"}]
        if entity_id:
            crit.append({"link": "AND", "field": 80, "searchtype": "equals", "value": entity_id})
        rows, total = search_all(api, "Ticket", crit, REP_COLS)
        rows = _rows(rows, api)
        cnt = Counter(str(_g(r, group_by) or "—") for r in rows)
        return dump({"total": total, "truncated": total > len(rows), "group_by": group_by,
                     "counts": dict(cnt.most_common())})

    @mcp.tool(annotations=RO)
    def overdue_tickets(entity_id: int | None = None, limit: int = 50) -> str:
        """Unsolved tickets whose time_to_resolve (SLA deadline) is already past."""
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        crit = [{"link": "AND", "field": 12, "searchtype": "equals", "value": "notold"},
                {"link": "AND", "field": 18, "searchtype": "lessthan", "value": now}]
        if entity_id:
            crit.append({"link": "AND", "field": 80, "searchtype": "equals", "value": entity_id})
        res = api.search("Ticket", crit, TICKET_COLS, limit=min(limit, 50), sort=18, order="ASC", uid_cols=False)
        return dump({"total": res.get("totalcount", 0),
                     "tickets": resolve_users(api, label_rows(res.get("data", []), TICKET_LABELS))})

    @mcp.tool(annotations=RO)
    def backlog_summary(entity_id: int | None = None) -> str:
        """Open (not solved/closed) tickets by age bucket and by assignee."""
        crit = [{"link": "AND", "field": 12, "searchtype": "equals", "value": "notold"}]
        if entity_id:
            crit.append({"link": "AND", "field": 80, "searchtype": "equals", "value": entity_id})
        rows, total = search_all(api, "Ticket", crit, REP_COLS)
        rows = _rows(rows, api)
        buckets: Counter = Counter()
        now = datetime.now()
        for r in rows:
            d = _g(r, "opened")
            try:
                age = (now - datetime.strptime(str(d)[:19], "%Y-%m-%d %H:%M:%S")).days
            except Exception:
                buckets["unknown"] += 1
                continue
            buckets["≤1 дн" if age <= 1 else "2-7 дн" if age <= 7 else "8-30 дн" if age <= 30 else ">30 дн"] += 1
        by_assignee: Counter = Counter()
        for r in rows:  # a ticket with several assignees counts once for each of them
            for who in (str(_g(r, "assignee")).split(", ") if _g(r, "assignee") else ["не призначено"]):
                by_assignee[who] += 1
        return dump({"total": total, "truncated": total > len(rows), "by_age": dict(buckets),
                     "by_assignee": dict(by_assignee.most_common())})
