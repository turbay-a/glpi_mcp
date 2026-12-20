from __future__ import annotations

import argparse
import atexit
import secrets
import sys

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from .config import Settings, load_settings
from .context import NAME_STYLE, Ctx
from .guard import GuardedFastMCP
from .redact import PERSON, Redactor
from .legacy import LegacyClient
from .tools import assets, directory, generic, reports, tickets
from .v2 import V2Client


def _net_options(s: Settings) -> dict:
    """HTTP-transport options (ignored by stdio). Stateless: every request stands alone, so the caller
    identity set by the auth middleware is the identity of the tool call and no session can be hijacked."""
    hosts = [h.strip() for h in s.mcp_allowed_hosts.split(",") if h.strip()]
    return dict(
        host=s.mcp_host, port=s.mcp_port, stateless_http=True, json_response=True,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=bool(hosts),
                                                     allowed_hosts=hosts, allowed_origins=[]),
    )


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
        red = Redactor(salt, tuple(s.keep_domains.split(",")), lang=s.redact_lang)
        NAME_STYLE.update(login=False, hide=not s.show_names,
                          pseudo=lambda uid: f"{PERSON[red.lang]} {red.pseudonym('user', str(uid))}")
        ctx.redactor = red
        mcp: FastMCP = GuardedFastMCP("glpi-business", redactor=red, rate_limit=s.rate_limit, **_net_options(s))
        modules = (tickets, reports)  # metadata + aggregates only
    else:
        mcp = FastMCP("glpi", **_net_options(s))
        modules = (tickets, assets, directory, reports, generic)
    for mod in modules:
        mod.register(mcp, ctx)
    for name in (n.strip() for n in s.disabled_tools.split(",")):
        if name:
            try:
                mcp.remove_tool(name)
            except Exception:
                print(f"glpi-mcp: GLPI_DISABLED_TOOLS: unknown tool {name!r}", file=sys.stderr)
    return mcp


def serve_http(server: FastMCP, s: Settings) -> None:
    """Streamable HTTP behind bearer-token auth. Refuses to start without tokens."""
    import uvicorn

    from .auth import BearerAuthMiddleware, parse_tokens

    tokens = parse_tokens(s.mcp_tokens)
    if not tokens:
        raise RuntimeError("HTTP mode needs GLPI_MCP_TOKENS (generate one with `glpi-mcp token`); "
                           "refusing to start an unauthenticated server")
    if s.business and not s.redact_salt:
        print("glpi-mcp: WARNING GLPI_REDACT_SALT is empty: pseudonym tags change on every restart", file=sys.stderr)
    tls = bool(s.mcp_tls_cert and s.mcp_tls_key)
    if s.mcp_host not in ("127.0.0.1", "localhost", "::1") and not tls:
        print("glpi-mcp: WARNING listening on a non-loopback address without TLS: the bearer token travels in "
              "clear text. Put a TLS-terminating reverse proxy in front or set GLPI_MCP_TLS_CERT/KEY.",
              file=sys.stderr)
    app = BearerAuthMiddleware(server.streamable_http_app(), tokens, fail_limit=s.mcp_auth_fail_limit)
    proxies = s.mcp_trusted_proxies.strip()
    uvicorn.run(app, host=s.mcp_host, port=s.mcp_port, log_level="warning", access_log=False, server_header=False,
                proxy_headers=bool(proxies), forwarded_allow_ips=proxies or None,
                ssl_certfile=s.mcp_tls_cert or None, ssl_keyfile=s.mcp_tls_key or None)


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(prog="glpi-mcp", description="GLPI MCP server (stdio by default)")
    sub = ap.add_subparsers(dest="cmd")
    tk = sub.add_parser("token", help="generate a bearer token for HTTP mode")
    tk.add_argument("--name", default="client", help="name shown in the audit log (default: client)")
    ap.add_argument("--http", action="store_true", help="serve streamable HTTP with bearer-token auth")
    args = ap.parse_args(argv)

    if args.cmd == "token":
        from .auth import generate_token
        token, digest = generate_token()
        print(f"Token (give it to the client, it is shown only once):\n  {token}\n")
        print(f"Server setting (stores only the hash):\n  GLPI_MCP_TOKENS={args.name}:sha256:{digest}")
        return

    try:
        settings = load_settings()
        http = args.http or settings.mcp_transport.strip().lower() == "http"
        server = build_server(settings)
        if http:
            serve_http(server, settings)
            return
    except Exception as e:  # missing env etc.
        print(f"glpi-mcp: cannot start: {e}", file=sys.stderr)
        sys.exit(1)
    server.run()


if __name__ == "__main__":
    main()
