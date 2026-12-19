from __future__ import annotations

import atexit
import secrets
import sys

from mcp.server.fastmcp import FastMCP

from .config import Settings, load_settings
from .context import NAME_STYLE, Ctx
from .guard import GuardedFastMCP
from .redact import Redactor
from .legacy import LegacyClient
from .tools import assets, directory, generic, reports, tickets
from .v2 import V2Client


def build_server(settings: Settings | None = None) -> FastMCP:
    s = settings or load_settings()
    biz = s.business
    ctx = Ctx(s, LegacyClient(s), None if biz else (V2Client(s) if s.v2_enabled else None))
    atexit.register(ctx.api.close)
    if biz:
        salt = s.redact_salt
        if not salt:
            salt = secrets.token_hex(16)
            print("glpi-mcp: GLPI_REDACT_SALT not set; pseudonym tags change on restart", file=sys.stderr)
        red = Redactor(salt, tuple(s.keep_domains.split(",")))
        NAME_STYLE.update(login=False, hide=not s.show_names,
                          pseudo=lambda uid: f"Співробітник {red.pseudonym('user', str(uid))}")
        ctx.redactor = red
        mcp: FastMCP = GuardedFastMCP("glpi-business", redactor=red)
        modules = (tickets, reports)  # metadata + aggregates only
    else:
        mcp = FastMCP("glpi")
        modules = (tickets, assets, directory, reports, generic)
    for mod in modules:
        mod.register(mcp, ctx)
    return mcp


def main() -> None:
    try:
        server = build_server()
    except Exception as e:  # missing env etc.
        print(f"glpi-mcp: cannot start: {e}", file=sys.stderr)
        sys.exit(1)
    server.run()


if __name__ == "__main__":
    main()
