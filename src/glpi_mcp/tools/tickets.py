from __future__ import annotations

import mimetypes
import os
import re
from datetime import datetime
from typing import Annotated, Literal

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from pydantic import Field

from ..context import TICKET_COLS, TICKET_LABELS, Ctx, label_rows, resolve_users, user_name
from ..security import UNTRUSTED_NOTICE
from ..summary import short_description
from ..formatting import PRIORITY, TICKET_STATUS, TICKET_TYPE, clean_obj, dump

RO = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
RW = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=False)

# Ticket_User / Group_Ticket actor types
ACTOR = {"requester": 1, "assignee": 2, "observer": 3}
ROLE = {v: k for k, v in ACTOR.items()}


MAX_TEXT = 20_000   # longest content accepted by write tools
MAX_UPLOAD = 20 * 1024 * 1024
Text = Annotated[str, Field(max_length=MAX_TEXT)]
Title = Annotated[str, Field(max_length=250)]
PosInt = Annotated[int, Field(ge=1)]
_SAFE_QUERY = re.compile(r"[\w\s-]+")


def _window(limit: int, start: int) -> tuple[int, int]:
    return max(1, min(limit, 50)), max(0, min(start, 100_000))


def _unsafe_business_query(text: str, redactor) -> str | None:
    """Business text search must not work as an oracle for hidden data: searching for "192.168.1" or
    "пароль: a" and watching the hit count would reveal the very values the filter hides, one
    character at a time. Only short plain words are allowed; anything the filter would change,
    anything with dots/colons/@/slashes or long digit runs is refused."""
    t = text.strip()
    if not 3 <= len(t) <= 60:
        return "довжина запиту має бути від 3 до 60 символів"
    if not _SAFE_QUERY.fullmatch(t) or re.search(r"\d{4,}", t):
        return "дозволені лише літери, цифри (до 3 підряд), пробіл і дефіс"
    if redactor is None or redactor.scrub(t) != t:
        return "запит схожий на чутливі дані (адреса, пароль, ключ тощо)"
    return None


def register(mcp: FastMCP, c: Ctx) -> None:
    api = c.api

    @mcp.tool(annotations=RO)
    def search_tickets(
        text: str = "",
        status: Literal["any", "open", "pending", "solved", "closed", "notclosed"] | int = "notclosed",
        category_id: int | None = None,
        requester_id: int | None = None,
        assignee_id: int | None = None,
        entity_id: int | None = None,
        opened_after: str = "",
        opened_before: str = "",
        limit: int = 20,
        start: int = 0,
        with_summary: bool = False,
    ) -> str:
        """Search tickets. with_summary=true adds a short cleaned description to each row. Dates as YYYY-MM-DD. status: open=new/in progress (1-4 not solved),
        pending=4, solved=5, closed=6, notclosed=all but closed, or a numeric status 1-6.
        Returns id, title, status, priority, dates, category, requester, assignee, entity."""
        limit, start = _window(limit, start)
        if text and c.business:
            why = _unsafe_business_query(text, c.redactor)
            if why:
                return dump({"error": f"Пошук за таким текстом у бізнес-режимі заборонено: {why}"})
        crit: list[dict] = []

        def add(field: int, stype: str, value, link: str = "AND"):
            crit.append({"link": link, "field": field, "searchtype": stype, "value": value})

        if text:
            add(1, "contains", text)
        if isinstance(status, int):
            add(12, "equals", status)
        else:
            m = {"open": "notold", "pending": 4, "solved": 5, "closed": 6, "notclosed": "notclosed"}
            if status != "any":
                add(12, "equals", m[status])
        if category_id:
            add(7, "equals", category_id)
        if requester_id:
            add(4, "equals", requester_id)
        if assignee_id:
            add(5, "equals", assignee_id)
        if entity_id:
            add(80, "equals", entity_id)
        if opened_after:
            add(15, "morethan", f"{opened_after} 00:00:00")
        if opened_before:
            add(15, "lessthan", f"{opened_before} 23:59:59")
        cols = TICKET_COLS + ([21] if with_summary else [])
        res = api.search("Ticket", crit, cols, start=start, limit=limit, sort=19, uid_cols=False)
        data = res.get("data", [])
        rows = clean_obj(resolve_users(api, label_rows(data, TICKET_LABELS)), 300)
        if with_summary:
            if c.business and c.redactor is None:
                raise RuntimeError("redactor missing")  # fail closed
            for row, raw in zip(rows, data):
                row["summary"] = short_description(raw.get("21"), c.redactor)
        out = {"total": res.get("totalcount", 0), "tickets": rows}
        if with_summary:
            out["_notice"] = UNTRUSTED_NOTICE
        return dump(out)

    def get_ticket(ticket_id: PosInt) -> str:
        """Full ticket card: fields (dropdowns expanded), actors, followups, tasks, solutions,
        documents and linked assets."""
        t = api.get_item("Ticket", ticket_id, expand_dropdowns="true", with_devices="false")
        out = {"_notice": UNTRUSTED_NOTICE, "ticket": clean_obj(t, 4000)}
        timeline = None
        if c.v2:
            try:
                timeline = c.v2.ticket_timeline(ticket_id)
            except Exception:
                timeline = None
        if timeline is not None:
            out["timeline"] = clean_obj(timeline, 2000)
        else:
            for key, sub in [("followups", "ITILFollowup"), ("tasks", "TicketTask"),
                             ("solutions", "ITILSolution")]:
                out[key] = clean_obj(api.get_subitems("Ticket", ticket_id, sub, expand_dropdowns="true"), 2000)
        out["users"] = [{"role": ROLE.get(r.get("type"), r.get("type")),
                         "user": user_name(api, int(r["users_id"])), "user_id": r["users_id"]}
                        for r in api.get_subitems("Ticket", ticket_id, "Ticket_User")]
        groups = []
        for r in api.get_subitems("Ticket", ticket_id, "Group_Ticket"):
            try:
                g = api.get_item("Group", int(r["groups_id"])).get("completename")
            except Exception:
                g = None
            groups.append({"role": ROLE.get(r.get("type"), r.get("type")), "group": g or f"#{r['groups_id']}",
                           "group_id": r["groups_id"]})
        out["groups"] = groups
        docs = []
        for r in api.get_subitems("Ticket", ticket_id, "Document_Item"):
            try:
                d = api.get_item("Document", int(r["documents_id"]))
                name, fn = d.get("name"), d.get("filename")
            except Exception:
                name = fn = None
            docs.append({"document_id": r["documents_id"], "name": name, "filename": fn,
                         "added": r.get("date_creation"),
                         "added_by": user_name(api, int(r["users_id"])) if r.get("users_id") else None})
        out["documents"] = docs
        out["items"] = clean_obj(api.get_subitems("Ticket", ticket_id, "Item_Ticket"))
        return dump(out)

    @mcp.tool(annotations=RO)
    def list_ticket_categories(name_contains: str = "") -> str:
        """ITIL categories (id, completename)."""
        rows = api.list_items("ITILCategory", range="0-499")
        out = [{"id": r["id"], "name": r.get("completename") or r.get("name")} for r in rows
               if name_contains.lower() in str(r.get("completename", r.get("name", ""))).lower()]
        return dump(out)

    def get_ticket_business(ticket_id: PosInt) -> str:
        """Ticket status card: title, a short cleaned description (no comments), status, priority,
        category, organization, dates, SLA deadline, people involved and a content-free timeline
        (event type, date, author)."""
        if c.redactor is None:
            raise RuntimeError("redactor missing")  # fail closed
        t = api.get_item("Ticket", ticket_id, expand_dropdowns="true")
        events = []
        for kind, sub in (("коментар", "ITILFollowup"), ("задача", "TicketTask"), ("рішення", "ITILSolution")):
            for r in api.get_subitems("Ticket", ticket_id, sub):
                uid = r.get("users_id")
                events.append({"type": kind, "date": r.get("date_creation") or r.get("date"),
                               "author": user_name(api, int(uid)) if uid else None})
        events.sort(key=lambda e: str(e["date"]))
        people: dict[str, list] = {"requester": [], "assignee": [], "observer": []}
        for r in api.get_subitems("Ticket", ticket_id, "Ticket_User"):
            role = ROLE.get(r.get("type"))
            if role:
                people[role].append(user_name(api, int(r["users_id"])))
        return dump(clean_obj({
            "_notice": UNTRUSTED_NOTICE,
            "id": t.get("id"), "title": t.get("name"),
            "status": TICKET_STATUS.get(t.get("status"), t.get("status")),
            "priority": PRIORITY.get(t.get("priority"), t.get("priority")),
            "type": TICKET_TYPE.get(t.get("type"), t.get("type")),
            "category": t.get("itilcategories_id"), "entity": t.get("entities_id"),
            "opened": t.get("date"), "taken_into_account": t.get("takeintoaccountdate"),
            "solved": t.get("solvedate"), "closed": t.get("closedate"), "modified": t.get("date_mod"),
            "time_to_resolve": t.get("time_to_resolve"),
            "summary": short_description(t.get("content"), c.redactor),
            "people": people, "timeline": events,
            "attachments_count": len(api.get_subitems("Ticket", ticket_id, "Document_Item")),
        }, 500))

    def list_entities(name_contains: str = "") -> str:
        """Organizations (entities): id and full name."""
        rows = api.list_items("Entity", range="0-499")
        return dump([{"id": r["id"], "name": r.get("completename")} for r in rows
                     if name_contains.lower() in str(r.get("completename", "")).lower()])

    if c.business:
        mcp.tool(name="get_ticket", annotations=RO)(get_ticket_business)
        mcp.tool(annotations=RO)(list_entities)
        return
    mcp.tool(annotations=RO)(get_ticket)

    if c.read_only:
        return

    @mcp.tool(annotations=RW)
    def create_ticket(
        title: Title,
        content: Text,
        requester_id: int | None = None,
        assignee_id: int | None = None,
        entity_id: int | None = None,
        category_id: int | None = None,
        ticket_type: Literal[1, 2] = 2,
        priority: int = 3,
        opening_date: str = "",
    ) -> str:
        """Create a ticket. ticket_type 1=incident, 2=request. opening_date 'YYYY-MM-DD HH:MM:SS'
        — pass it when the real start differs from now (otherwise GLPI stamps the API call time)."""
        data: dict = {"name": title, "content": content, "type": ticket_type, "priority": priority}
        if requester_id:
            data["_users_id_requester"] = requester_id
        if assignee_id:
            data["_users_id_assign"] = assignee_id
        if entity_id is not None:
            data["entities_id"] = entity_id
        if category_id:
            data["itilcategories_id"] = category_id
        if opening_date:
            datetime.strptime(opening_date, "%Y-%m-%d %H:%M:%S")
            data["date"] = opening_date
        return dump(api.create("Ticket", data))

    @mcp.tool(annotations=RW)
    def update_ticket(
        ticket_id: PosInt,
        status: int | None = None,
        category_id: int | None = None,
        priority: int | None = None,
        urgency: int | None = None,
        title: Title | None = None,
    ) -> str:
        """Update ticket fields. status: 1 new, 2 assigned, 3 planned, 4 pending, 5 solved, 6 closed.
        To solve a ticket prefer add_solution."""
        data = {k: v for k, v in {"status": status, "itilcategories_id": category_id,
                                  "priority": priority, "urgency": urgency, "name": title}.items()
                if v is not None}
        if not data:
            return "Nothing to update"
        return dump(api.update("Ticket", ticket_id, data))

    @mcp.tool(annotations=RW)
    def assign_ticket(ticket_id: PosInt, user_id: int | None = None, group_id: int | None = None,
                      role: Literal["assignee", "requester", "observer"] = "assignee") -> str:
        """Add a user and/or group to a ticket with a role."""
        res = []
        if user_id:
            res.append(api.create("Ticket_User", {"tickets_id": ticket_id, "users_id": user_id,
                                                  "type": ACTOR[role]}))
        if group_id:
            res.append(api.create("Group_Ticket", {"tickets_id": ticket_id, "groups_id": group_id,
                                                   "type": ACTOR[role]}))
        return dump(res or "Provide user_id and/or group_id")

    @mcp.tool(annotations=RW)
    def add_followup(ticket_id: PosInt, content: Text, private: bool = False) -> str:
        """Add a followup (comment) to a ticket."""
        return dump(api.create("ITILFollowup", {"itemtype": "Ticket", "items_id": ticket_id,
                                                "content": content, "is_private": int(private)}))

    @mcp.tool(annotations=RW)
    def add_task(ticket_id: PosInt, content: str, duration_minutes: int = 0, private: bool = False) -> str:
        """Add a task to a ticket, optionally with time spent."""
        d: dict = {"tickets_id": ticket_id, "content": content, "is_private": int(private)}
        if duration_minutes:
            d["actiontime"] = duration_minutes * 60
        return dump(api.create("TicketTask", d))

    @mcp.tool(annotations=RW)
    def add_solution(ticket_id: PosInt, content: Text) -> str:
        """Propose a solution; GLPI moves the ticket to 'Solved' (5)."""
        return dump(api.create("ITILSolution", {"itemtype": "Ticket", "items_id": ticket_id,
                                                "content": content}))

    root = os.path.realpath(os.path.expanduser(c.settings.upload_dir)) if c.settings.upload_dir else ""
    if not root:  # arbitrary-file-read guard: the tool exists only when an upload folder is configured
        return

    @mcp.tool(annotations=RW)
    def attach_document(ticket_id: PosInt, file_path: str) -> str:
        """Upload a file from the configured upload folder (GLPI_UPLOAD_DIR) and attach it to a ticket (max 20 MB).
        file_path is relative to that folder."""
        p = os.path.realpath(os.path.join(root, file_path))  # resolves .. and symlinks before the check
        if os.path.commonpath([root, p]) != root:
            return "File must be inside the upload folder"
        if not os.path.isfile(p):
            return f"File not found: {file_path}"
        if os.path.getsize(p) > MAX_UPLOAD:
            return "File is larger than 20 MB"
        with open(p, "rb") as f:
            data = f.read()
        name = os.path.basename(p)
        mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
        return dump({"document_id": api.upload_document(ticket_id, name, data, mime)})
