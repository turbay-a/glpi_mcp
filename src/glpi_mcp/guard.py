"""Output guard: every tool result of the business profile passes through the Redactor.

Fail-closed: if anything goes wrong, the call fails instead of returning unredacted data.
"""
from __future__ import annotations

import asyncio
import json
import logging
import sys
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.types import TextContent

from .redact import Redactor
from .security import RateLimiter, current_client, public_error

log = logging.getLogger("glpi_mcp.audit")
if not log.handlers:
    _h = logging.StreamHandler(sys.stderr)
    _h.setFormatter(logging.Formatter("%(asctime)s AUDIT %(message)s"))
    log.addHandler(_h)
    log.setLevel(logging.INFO)
    log.propagate = False


def _scrub_text(r: Redactor, text: str) -> str:
    try:
        data = json.loads(text)
    except ValueError:
        return r.scrub(text)
    if isinstance(data, (dict, list)):
        return json.dumps(r.scrub_obj(data), ensure_ascii=False, indent=1)
    return r.scrub(text)


def _scrub_result(r: Redactor, res: Any) -> Any:
    if isinstance(res, tuple):
        return tuple(_scrub_result(r, x) for x in res)
    if isinstance(res, dict):
        out = {}
        for k, v in res.items():
            out[k] = _scrub_text(r, v) if isinstance(v, str) else r.scrub_obj(v)
        return out
    if isinstance(res, (list, tuple)):
        items = []
        for c in res:
            if isinstance(c, TextContent):
                items.append(TextContent(type="text", text=_scrub_text(r, c.text)))
            else:
                raise RuntimeError(f"non-text content blocked in business profile: {type(c).__name__}")
        return items
    raise RuntimeError(f"unexpected tool result type {type(res).__name__}")


class GuardedFastMCP(FastMCP):
    def __init__(self, *a: Any, redactor: Redactor, rate_limit: int = 0, **kw: Any):
        super().__init__(*a, **kw)
        self._redactor = redactor
        self._limiter = RateLimiter(rate_limit)

    async def call_tool(self, name: str, arguments: dict[str, Any]):  # type: ignore[override]
        client = current_client.get()
        if not self._limiter.allow(client):
            log.warning("client=%s tool=%s RATE-LIMITED", client, name)
            raise RuntimeError(f"Забагато запитів. Спробуйте через {self._limiter.retry_after(client)} с")
        before = dict(self._redactor.counts)
        try:
            res = await super().call_tool(name, arguments)
        except Exception as e:  # the raw message can hold internal URLs / GLPI bodies: never forward it
            log.warning("client=%s tool=%s ERROR %s: %s", client, name, type(e).__name__, str(e)[:300])
            raise RuntimeError(public_error(e)) from None
        try:
            # regex work off the event loop, so a heavy text cannot stall other clients
            safe = await asyncio.to_thread(_scrub_result, self._redactor, res)
        except Exception as e:
            log.error("client=%s tool=%s BLOCKED (%s)", client, name, type(e).__name__)
            raise RuntimeError("Відповідь приховано: помилка фільтра обезличення") from None
        delta = {k: v - before.get(k, 0) for k, v in self._redactor.counts.items() if v != before.get(k, 0)}
        log.info("client=%s tool=%s args=%s redacted=%s", client, name, sorted(arguments), delta or "-")
        return safe
