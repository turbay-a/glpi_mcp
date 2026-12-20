# glpi-mcp

🌐 [Українська](README.md) · **English** · [Русский](README.ru.md)

MCP server for GLPI 12 (tested on 12.0.0; the legacy REST API is also compatible with 11.x). It is built on the legacy REST API (`apirest.php`) and optionally uses the new API v2 (`api.php`, OAuth2) for the ticket timeline. Deletion is not supported. `GLPI_READ_ONLY=1` removes every write tool.

## GLPI setup
1. Setup → General → API: enable the REST API and allow "login with API token".
2. Setup → General → API → API clients: create a client (restrict by IP) and copy the **App-Token**.
3. User profile → Remote access keys → generate an **API token** (`GLPI_USER_TOKEN`). The user's rights are the MCP's rights.
4. (Optional, API v2) Setup → OAuth clients → create a client with the "password" grant and scope `api`; set `GLPI_OAUTH_*`, `GLPI_USERNAME`, `GLPI_PASSWORD`.

## Installation
```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
cp .env.example .env   # fill in
.venv/bin/pytest
```

## Connecting (Claude Code, `.mcp.json`)
```json
{ "mcpServers": { "glpi": {
  "command": "/path/to/glpi_mcp/.venv/bin/glpi-mcp",
  "env": { "GLPI_URL": "https://glpi.example.com", "GLPI_USER_TOKEN": "…", "GLPI_APP_TOKEN": "…", "GLPI_READ_ONLY": "1" }
} } }
```

## Docker
The server speaks stdio, so the container is started **by the MCP client itself** (`docker run -i`, no `-t`). The image contains no secrets: settings come only from environment variables, and `.env` is never copied into the image (`.dockerignore`). It runs as an unprivileged user.

```bash
docker build -t glpi-mcp:1.1.0 .
cp .env.example .env   # fill in; for business use GLPI_PROFILE=business and a permanent GLPI_REDACT_SALT
```

`.mcp.json` (Claude Code / Desktop):
```json
{ "mcpServers": { "glpi": {
  "command": "docker",
  "args": ["run", "-i", "--rm", "--read-only", "--cap-drop", "ALL",
           "--security-opt", "no-new-privileges:true",
           "--env-file", "/absolute/path/to/.env", "glpi-mcp:1.1.0"]
} } }
```

With compose: `docker compose build`, then `docker compose run --rm -T glpi-mcp`. If GLPI runs on the same machine, use `host.docker.internal` (macOS/Windows) or the host IP instead of `localhost`. For a self-signed certificate: `GLPI_VERIFY_SSL=0`. The filter's audit log goes to the container's stderr.

## Network mode and bearer token
By default the server speaks stdio (local, no network). For network access (for example for business users) there is an HTTP mode with mandatory `Authorization: Bearer <token>` authentication.

```bash
glpi-mcp token --name boss        # prints the token (give it to the client) and the line for .env
# .env:  GLPI_MCP_TOKENS=boss:sha256:<hex>   GLPI_MCP_TRANSPORT=http
glpi-mcp --http                   # listens on 127.0.0.1:8000, endpoint /mcp
```

- The server stores only the SHA-256 of a token; several tokens: `GLPI_MCP_TOKENS=boss:sha256:…,reports:sha256:…` (the name shows up in the audit log).
- Without tokens the server **refuses to start**. After 10 failed attempts from an address: `429` for a minute.
- **TLS is required outside `localhost`** (nginx/Caddy proxy or `GLPI_MCP_TLS_CERT/KEY`), otherwise the token travels in clear text.
- Client: `{ "mcpServers": { "glpi": { "type": "http", "url": "https://mcp.example.com/mcp", "headers": { "Authorization": "Bearer <token>" } } } }`.
- Docker: `docker compose up -d glpi-mcp-http` (port published on `127.0.0.1` only, then through a TLS proxy).
- Threat model, the risks that were checked and the residual risks: [SECURITY.md](SECURITY.md) (Ukrainian). More settings: `GLPI_UPLOAD_DIR` (attachments only from this folder), `GLPI_DISABLED_TOOLS`, `GLPI_RATE_LIMIT`.

## Tools
- **Tickets:** `search_tickets`, `get_ticket`, `list_ticket_categories`; write: `create_ticket`, `update_ticket`, `assign_ticket`, `add_followup`, `add_task`, `add_solution`, `attach_document` (only when `GLPI_UPLOAD_DIR` is set)
- **Inventory:** `search_assets`, `get_asset`, `list_locations`, `list_states`; write: `update_asset`
- **People and organizations:** `find_user`, `get_user_overview`, `list_entities`, `list_groups`
- **Reports:** `ticket_stats`, `overdue_tickets`, `backlog_summary`
- **Generic:** `list_search_options`, `glpi_search`, `get_item`

## `business` profile (access for business users)
`GLPI_PROFILE=business` gives read-only access to metadata; everything the server returns passes through the redaction filter ([redact.py](src/glpi_mcp/redact.py), [guard.py](src/glpi_mcp/guard.py)).

- **Tools:** `search_tickets`, `get_ticket` (no text: status, dates, SLA, participants, a content-free event timeline, attachment count), `list_ticket_categories`, `list_entities`, `ticket_stats`, `backlog_summary`, `overdue_tickets`. No writes, no generic search, no users, no assets, no attachments.
- **The filter** replaces secrets (passwords by context, keys, tokens), IPs/networks/IPv6/MAC, domains, URLs, hosts, paths, ports, emails, phone numbers, tax IDs/card numbers/serial numbers with stable tags such as `[internal IP 3fa9]` (with `GLPI_REDACT_LANG=en`). The same IP always gets the same tag.
- **Text search in business** is restricted (title only, plain words of 3–60 characters, no `.:@/`): otherwise the number of hits could be used to guess hidden IPs or passwords character by character. A `GLPI_RATE_LIMIT` per-minute limit applies too, and errors are returned without technical details.
- **Fail-closed:** a filter error means no response is returned. Every call is logged to stderr (`AUDIT tool=… redacted={…}`).
- **People's names:** `GLPI_SHOW_NAMES=0` replaces them with pseudonyms; logins and emails are never shown in names.
- **Not redacted yet:** proper names in free text (project names, surnames in ticket titles and descriptions).
- Recommendation: use a dedicated GLPI user with a restricted profile and only the needed entities. It is a second line of defence.
- **Short ticket description:** `get_ticket` returns a `summary` field, and `search_tickets(with_summary=true)` adds it to every row ([summary.py](src/glpi_mcp/summary.py)). Order of steps: strip boilerplate (Teams chat header, quoted emails, log dumps) → redact the **whole** text → only then truncate to 400 characters. Truncating before redaction is not allowed: an IP or password cut in half would not be recognized.

### Configuring the filter

**1. Via `.env`** (no code changes; restart the MCP server after editing):

| Variable | What it does |
|---|---|
| `GLPI_PROFILE=business` | enables the profile and the filter. Without it (`admin`) there is no filter at all |
| `GLPI_REDACT_SALT` | secret for the tags. **Set a permanent value**: otherwise the server generates a random one on every start and the tags (`[internal IP 3fa9]`) change after a restart. Do not publish it: with it the tags can be brute-forced |
| `GLPI_SHOW_NAMES` | `1` shows full names in requester/assignee fields, `0` replaces them with `Employee a3f9`. Logins and emails are never shown. It affects structured fields only, not free text |
| `GLPI_REDACT_LANG` | language of the tags and pseudonyms: `uk` (default, `[внутр. IP 3fa9]`, `Співробітник a3f9`), `en` (`[internal IP 3fa9]`, `Employee a3f9`), `ru` (`[внутр. IP 3fa9]`, `Сотрудник a3f9`). Only the redaction tags and people pseudonyms are translated; field names, statuses and ticket texts are not |
| `GLPI_KEEP_DOMAINS` | comma-separated domains that are **not** masked (usually your own public one: `GLPI_KEEP_DOMAINS=ueex.com.ua,example.com`). Subdomains are kept too |

**2. In code** (restart required; run `pytest` after changes):

| What to change | Where |
|---|---|
| Add or remove a rule (new data type, different format) | [redact.py](src/glpi_mcp/redact.py), method `_build`: a line `add(regex, function)` |
| Top-level domains treated as domains | `TLDS` at the top of redact.py |
| Words that must **not** be treated as host names (`CVE-…`, `UTF-8`) | `NOT_HOST` in redact.py |
| Tag translations | `LABELS` at the top of redact.py |
| Length of the short description | `limit=400` in `short_description` ([summary.py](src/glpi_mcp/summary.py)) |
| Which boilerplate lines are stripped from a description | [summary.py](src/glpi_mcp/summary.py) |
| Which tools business users see | `modules = (tickets, reports)` in [server.py](src/glpi_mcp/server.py) |
| Format of people's names | `NAME_STYLE` in [context.py](src/glpi_mcp/context.py) |

**How the rules work.** Each rule is a pair "regex + replacement function". Rules run **one by one from top to bottom**, so order matters: keys and tokens first, then URLs, passwords, contacts, network data, and long "opaque" strings last. The result is idempotent: redacting twice changes nothing (the `[…]` tags are not matched again).

Two ways to replace a match:
- `self.mark("пароль приховано")` → `[password hidden]` (the same tag for every value);
- `self.tag("хост", value)` → `[host 3fa9]` (a stable tag: the same value always gives the same one, so you can tell it is the same server).

The labels in rules are written in Ukrainian. Translations live in the `LABELS` dictionary at the top of [redact.py](src/glpi_mcp/redact.py): when you add a new label, also add it to `LABELS['en']` and `LABELS['ru']`, otherwise it stays Ukrainian in those languages.

**Example: hide contract numbers like `ДОГ-2026/1234`.** Add this to `_build` before the "6. opaque blobs" block:

```python
add(r"\bДОГ-\d{4}/\d+\b", lambda m: self.mark("номер договору"))
```

**Example: an exception.** If the filter wrongly masks a harmless word, add its prefix to `NOT_HOST` (for words like `ABC-123`), or add the domain to `GLPI_KEEP_DOMAINS` (for domains).

**How to verify a change.**
1. Add a test to [tests/test_redact.py](tests/test_redact.py): `assert "ДОГ-2026/1234" not in r.scrub("see ДОГ-2026/1234")` (and the opposite, a check that ordinary text is unchanged).
2. `.venv/bin/python -m pytest`: all tests must pass, including "no false positives" and idempotence.
3. Look at a live response: `GLPI_PROFILE=business` and call `get_ticket` / `search_tickets(with_summary=true)`. The `AUDIT … redacted={…}` line on stderr shows how much of what was masked.

**Languages.** Keyword-based rules work for Ukrainian, Russian and English:

| Type | Keywords |
|---|---|
| Passwords | `пароль`/`парол*`, `password`, `passwd`, `pwd`, `pass` (the same for Ukrainian and Russian) |
| Secrets | `секрет*`, `токен`, `ключ`, `api key`, `psk`, `community` |
| Logins | `логін`, `логин`, `login`, `username` |
| Tax and company IDs | `ЄДРПОУ`, `ІПН`, `РНОКПП`, and `ИНН`, `ОГРН`, `СНИЛС`, `КПП` (up to 15 digits) |
| Serial numbers | `серійний номер`, `серийный номер`, `с/н`, `s/n`, `serial` |
| Phone numbers | Ukrainian `+380…`/`0XX…` and Russian/Kazakh `+7…`/`8 (XXX)…` |
| Boilerplate in descriptions | Teams chat header and email quotes: `Разговор в`, `Пользователь:`, `Начало:`, `От:`, `Отправлено:`, `написал(а):` |

Format-based rules (IP, domains, email, hosts, keys, URLs, MAC) do not depend on language. To add another language (Polish, Belarusian), add its words to the `login`, `password` and `secret` regexes in `_build` and to `_CHAT_HEAD`/`_QUOTE` in [summary.py](src/glpi_mcp/summary.py), then add tests in `tests/test_redact.py`.

**Limitations to be aware of.**
- The filter is regex-based: it does not understand meaning. Surnames, personal names and project names in free text are **not masked** (in structured fields they are, see `GLPI_SHOW_NAMES`).
- Over-masking is safer than under-masking, but a rule that is too broad hurts readability: after any change, look through a few real tickets.
- A new rule does not change responses already returned; it applies from the next request after a restart.
- The filter is one of two lines of defence. The other is a dedicated GLPI user with a restricted profile.

## Example prompts
1. "Show my open tickets and what changed today"
2. "Create a ticket from ivanov@… about a broken printer, category Printing, assign it to me"
3. "Summarize ticket #1234 and propose a solution"
4. "What equipment is assigned to Petrenko, and were there tickets for it?"
5. "Find a computer by serial number …"
6. "November report: tickets by organization and category"
7. "Which tickets are overdue by SLA and who owns them?"
8. "Attach this log to the ticket and add a comment"

## Notes on GLPI 12.0.0
- Satisfaction surveys (`TicketSatisfaction`) are not implemented: they did not work through REST in GLPI 11.0.7, and this was not re-checked on 12.0.0.
- Search field IDs (12 status, 15 opening date, 18 SLA…) are the standard ones; for custom ones see `list_search_options`.
- API v2 (ticket timeline) was verified on a live GLPI 12.0.0; on errors the server falls back to legacy.
