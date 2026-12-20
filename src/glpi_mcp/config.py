from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_prefix="GLPI_", extra="ignore")

    url: str
    user_token: str
    app_token: str = ""
    read_only: bool = False
    verify_ssl: bool = True
    timeout: float = 30.0
    # "all" = every entity the profile can see (recursive); "default" = keep GLPI's default; or an entity id
    active_entities: str = "all"

    # admin = full toolset; business = read-only metadata, every output redacted
    profile: str = "admin"
    redact_salt: str = ""          # secret for stable pseudonyms; random per process if empty
    show_names: bool = True        # business: show people's names (False -> pseudonyms)
    redact_lang: str = "uk"        # business: language of mask tags and pseudonyms: uk | en | ru
    keep_domains: str = ""         # business: comma-separated domains that are NOT masked

    upload_dir: str = ""           # attach_document works only for files inside this folder (off if empty)
    disabled_tools: str = ""       # comma-separated tool names to switch off
    rate_limit: int = 60           # business: tool calls per minute per client (0 = unlimited)

    # --- network mode (bearer-token protected streamable HTTP); stdio needs none of this
    mcp_transport: str = "stdio"   # stdio | http
    mcp_host: str = "127.0.0.1"
    mcp_port: int = 8000
    mcp_tokens: str = ""           # "name:token,name2:sha256:<hex>"; required for http
    mcp_allowed_hosts: str = ""    # Host header allow-list (comma separated), optional
    mcp_tls_cert: str = ""         # optional: terminate TLS here (otherwise put a TLS proxy in front)
    mcp_tls_key: str = ""
    mcp_trusted_proxies: str = ""  # comma-separated proxy IPs whose X-Forwarded-For is trusted (rate limit by real IP)
    mcp_auth_fail_limit: int = 10  # failed logins per minute per client address before 429

    oauth_client_id: str = ""
    oauth_client_secret: str = ""
    username: str = ""
    password: str = ""

    @property
    def business(self) -> bool:
        return self.profile.strip().lower() == "business"

    @property
    def legacy_base(self) -> str:
        return self.url.rstrip("/") + "/apirest.php"

    @property
    def v2_base(self) -> str:
        return self.url.rstrip("/") + "/api.php"

    @property
    def v2_enabled(self) -> bool:
        return all([self.oauth_client_id, self.oauth_client_secret, self.username, self.password])


def load_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
