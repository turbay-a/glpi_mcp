from __future__ import annotations

from typing import Literal

from typing import Annotated

from mcp.server.fastmcp import FastMCP
from pydantic import Field

from ..context import ASSET_COLS, ASSET_LABELS, Ctx, label_rows
from ..formatting import clean_obj, dump
from .tickets import RO, RW

AssetType = Literal["Computer", "Monitor", "NetworkEquipment", "Printer", "Phone",
                    "Peripheral", "Software", "SoftwareLicense"]


def register(mcp: FastMCP, c: Ctx) -> None:
    api = c.api

    @mcp.tool(annotations=RO)
    def search_assets(
        itemtype: AssetType = "Computer",
        name: str = "",
        serial: str = "",
        inventory_number: str = "",
        user_id: int | None = None,
        location_id: int | None = None,
        state_id: int | None = None,
        limit: int = 20,
        start: int = 0,
    ) -> str:
        """Search inventory items. Returns id, name, serial, inventory no, location, state, user, entity."""
        crit: list[dict] = []
        for field, stype, val in [(1, "contains", name), (5, "contains", serial),
                                  (6, "contains", inventory_number), (70, "equals", user_id),
                                  (3, "equals", location_id), (31, "equals", state_id)]:
            if val:
                crit.append({"link": "AND", "field": field, "searchtype": stype, "value": val})
        res = api.search(itemtype, crit, ASSET_COLS, start=start, limit=min(limit, 50), sort=1,
                         order="ASC", uid_cols=False)
        return dump({"total": res.get("totalcount", 0),
                     "items": clean_obj(label_rows(res.get("data", []), ASSET_LABELS), 300)})

    @mcp.tool(annotations=RO)
    def get_asset(itemtype: AssetType, asset_id: int) -> str:
        """Asset card: fields (dropdowns expanded), OS, installed software, network ports, and tickets
        linked to this asset."""
        out = {"asset": clean_obj(api.get_item(itemtype, asset_id, expand_dropdowns="true"), 1500)}
        subs = {
            "Computer": [("os", "Item_OperatingSystem"), ("software", "Item_SoftwareVersion"),
                         ("ports", "NetworkPort")],
            "NetworkEquipment": [("ports", "NetworkPort")],
            "Printer": [("ports", "NetworkPort")],
        }.get(itemtype, [])
        for key, sub in subs:
            try:
                out[key] = clean_obj(api.get_subitems(itemtype, asset_id, sub, expand_dropdowns="true"), 300)
            except Exception as e:  # sub-resource missing on some versions/profiles
                out[key] = f"unavailable: {e}"
        try:
            out["tickets"] = clean_obj(api.get_subitems(itemtype, asset_id, "Item_Ticket"), 300)
        except Exception as e:
            out["tickets"] = f"unavailable: {e}"
        return dump(out)

    @mcp.tool(annotations=RO)
    def list_locations(name_contains: str = "") -> str:
        """Locations (id, completename)."""
        rows = api.list_items("Location", range="0-499")
        return dump([{"id": r["id"], "name": r.get("completename")} for r in rows
                     if name_contains.lower() in str(r.get("completename", "")).lower()])

    @mcp.tool(annotations=RO)
    def list_states() -> str:
        """Asset states (id, name), e.g. In use / In stock / Retired."""
        return dump([{"id": r["id"], "name": r.get("completename") or r.get("name")}
                     for r in api.list_items("State", range="0-199")])

    if c.read_only:
        return

    @mcp.tool(annotations=RW)
    def update_asset(itemtype: AssetType, asset_id: int, user_id: int | None = None,
                     location_id: int | None = None, state_id: int | None = None,
                     comment: Annotated[str, Field(max_length=5000)] | None = None) -> str:
        """Update an asset's assigned user, location, state or comment."""
        data = {k: v for k, v in {"users_id": user_id, "locations_id": location_id,
                                  "states_id": state_id, "comment": comment}.items() if v is not None}
        if not data:
            return "Nothing to update"
        return dump(api.update(itemtype, asset_id, data))
