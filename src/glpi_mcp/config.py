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
    keep_domains: str = ""         # business: comma-separated domains that are NOT masked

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
