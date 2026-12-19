from __future__ import annotations

from dataclasses import dataclass

from .config import Settings
from .legacy import LegacyClient
from .redact import Redactor
from .v2 import V2Client


@dataclass
class Ctx:
    settings: Settings
    api: LegacyClient
    v2: V2Client | None
    redactor: "Redactor | None" = None

    @property
    def read_only(self) -> bool:
        return self.settings.read_only or self.settings.business

    @property
    def business(self) -> bool:
        return self.settings.business


# Stable GLPI search-option ids (core). Use list_search_options for anything else.
TICKET_COLS = [2, 1, 12, 3, 14, 15, 19, 7, 4, 5, 80, 18]
# 2 id, 1 title, 12 status, 3 priority, 14 type, 15 opened, 19 modified,
# 7 category, 4 requester, 5 assignee, 80 entity, 18 time_to_resolve
ASSET_COLS = [2, 1, 5, 6, 3, 31, 70, 80]
# 2 id, 1 name, 5 serial, 6 inventory no, 3 location, 31 state, 70 user, 80 entity
ASSET_TYPES = ["Computer", "Monitor", "NetworkEquipment", "Printer", "Phone",
               "Peripheral", "Software", "SoftwareLicense"]


TICKET_LABELS = {2: "id", 1: "title", 12: "status", 3: "priority", 14: "type", 15: "opened",
                 19: "modified", 7: "category", 4: "requester", 5: "assignee", 80: "entity",
                 18: "time_to_resolve"}
ASSET_LABELS = {2: "id", 1: "name", 5: "serial", 6: "inventory_no", 3: "location", 31: "state",
                70: "user", 80: "entity"}
USER_LABELS = {2: "id", 1: "login", 9: "firstname", 34: "lastname", 5: "email", 8: "active"}


def flat(v):
    """Multi-valued search cells come as {"0": a, "1": b}; join them."""
    if isinstance(v, dict):
        v = list(v.values())
    if isinstance(v, list):
        parts = [str(x) for x in v if x not in (None, "")]
        return ", ".join(parts) if parts else None
    return v


_USER_CACHE: dict[int, str] = {}
# Name style, set once at startup (business profile hides logins/emails, optionally names).
NAME_STYLE = {"login": True, "hide": False, "pseudo": lambda uid: f"Співробітник {uid}"}


def _fmt_name(uid: int, first, last, login) -> str:
    if NAME_STYLE["hide"]:
        return NAME_STYLE["pseudo"](uid)
    full = " ".join(x for x in (first, last) if x)
    if NAME_STYLE["login"]:
        return f"{full} ({login})" if full else str(login)
    return full or NAME_STYLE["pseudo"](uid)  # never fall back to a login: it is often an email


def user_names(api: LegacyClient) -> dict[int, str]:
    """id -> 'Firstname Lastname (login)'; loaded once per process, refreshed on miss by callers."""
    if _USER_CACHE:
        return _USER_CACHE
    rows, _ = search_all(api, "User", [], [2, 1, 9, 34], cap=5000)
    for r in rows:
        _USER_CACHE[int(r["2"])] = _fmt_name(int(r["2"]), flat(r.get("9")), flat(r.get("34")), r.get("1"))
    return _USER_CACHE


def user_name(api: LegacyClient, uid: int) -> str:
    """Name for one user id; falls back to GET /User/{id} for users missing from the cache."""
    names = user_names(api)
    if uid not in names:
        try:
            u = api.get_item("User", uid)
            names[uid] = _fmt_name(uid, u.get("firstname"), u.get("realname"), u.get("name"))
        except Exception:
            names[uid] = f"#{uid}"
    return names[uid]


def resolve_users(api: LegacyClient, rows: list[dict]) -> list[dict]:
    """Replace ids in 'requester'/'assignee' cells of already-labeled rows with names."""
    if not any(r.get(k) for r in rows for k in ("requester", "assignee")):
        return rows
    names = user_names(api)
    for r in rows:
        for k in ("requester", "assignee"):
            v = r.get(k)
            if v:
                r[k] = ", ".join(names.get(int(i), i) for i in str(v).split(", ") if i.strip().isdigit()) or v
    return rows


def label_rows(rows: list[dict], labels: dict[int, str]) -> list[dict]:
    """Numeric-keyed search rows -> {label: value}; status/priority/type get readable names."""
    from .formatting import PRIORITY, TICKET_STATUS, TICKET_TYPE
    out = []
    for r in rows:
        d = {}
        for fid, name in labels.items():
            v = flat(r.get(str(fid)))
            if name == "status" and v is not None:
                v = TICKET_STATUS.get(int(v), v)
            elif name == "priority" and v is not None:
                v = PRIORITY.get(int(v), v)
            elif name == "type" and v is not None:
                v = TICKET_TYPE.get(int(v), v)
            d[name] = v
        out.append(d)
    return out


def search_all(api: LegacyClient, itemtype: str, criteria: list[dict], cols: list[int],
               cap: int = 2000, page: int = 50) -> tuple[list[dict], int]:
    """Paginate through a search (GLPI caps page size). Returns (rows, totalcount)."""
    rows: list[dict] = []
    total = 0
    start = 0
    while start < cap:
        res = api.search(itemtype, criteria, cols, start=start, limit=page, uid_cols=False)
        total = int(res.get("totalcount", 0) or 0)
        data = res.get("data") or []
        rows.extend(data)
        start += page
        if start >= total or not data:
            break
    return rows, total
