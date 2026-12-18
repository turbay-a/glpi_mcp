# glpi-mcp

MCP-сервер для GLPI 11. Основа — legacy REST (`apirest.php`), опційно — новий API v2 (`api.php`, OAuth2) для таймлайну заявки. Видалення не підтримується. `GLPI_READ_ONLY=1` прибирає всі інструменти запису.

## Налаштування GLPI
1. Setup → General → API: увімкнути REST API, дозволити «login with API token».
2. Setup → General → API → API clients: створити клієнта (обмежити IP), скопіювати **App-Token**.
3. Профіль користувача → Remote access keys → згенерувати **API token** (`GLPI_USER_TOKEN`). Права користувача = права MCP.
4. (Опційно, API v2) Setup → OAuth clients → клієнт з grant «password», scope `api`; задати `GLPI_OAUTH_*`, `GLPI_USERNAME`, `GLPI_PASSWORD`.

## Встановлення
```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
cp .env.example .env   # заповнити
.venv/bin/pytest
```

## Підключення (Claude Code, `.mcp.json`)
```json
{ "mcpServers": { "glpi": {
  "command": "/Users/antur/glpi_mcp/.venv/bin/glpi-mcp",
  "env": { "GLPI_URL": "https://glpi.example.com", "GLPI_USER_TOKEN": "…", "GLPI_APP_TOKEN": "…", "GLPI_READ_ONLY": "1" }
} } }
```

## Інструменти
- **Заявки:** `search_tickets`, `get_ticket`, `list_ticket_categories`; запис: `create_ticket`, `update_ticket`, `assign_ticket`, `add_followup`, `add_task`, `add_solution`, `attach_document`
- **Інвентар:** `search_assets`, `get_asset`, `list_locations`, `list_states`; запис: `update_asset`
- **Люди й організації:** `find_user`, `get_user_overview`, `list_entities`, `list_groups`
- **Звіти:** `ticket_stats`, `overdue_tickets`, `backlog_summary`
- **Універсальні:** `list_search_options`, `glpi_search`, `get_item`

## Профіль `business` (доступ для бізнесу)
`GLPI_PROFILE=business` дає лише читання метаданих; усе, що повертає сервер, проходить фільтр обезличення ([redact.py](src/glpi_mcp/redact.py), [guard.py](src/glpi_mcp/guard.py)).

- **Інструменти:** `search_tickets`, `get_ticket` (без тексту: статус, дати, SLA, учасники, хронологія подій без змісту, кількість вкладень), `list_ticket_categories`, `list_entities`, `ticket_stats`, `backlog_summary`, `overdue_tickets`. Немає запису, універсального пошуку, користувачів, техніки, вкладень.
- **Фільтр** замінює секрети (паролі за контекстом, ключі, токени), IP/мережі/IPv6/MAC, домени, URL, хости, шляхи, порти, email, телефони, ІПН/картки/серійні номери стабільними мітками `[внутр. IP 3fa9]`. Той самий IP завжди має ту саму мітку.
- **Fail-closed:** помилка фільтра = відповідь не віддається. Кожен виклик пишеться в stderr (`AUDIT tool=… redacted={…}`).
- **Імена людей:** `GLPI_SHOW_NAMES=0` замінює їх псевдонімами; логіни/email в іменах не показуються ніколи.
- **Поки не обезличується:** власні назви в довільному тексті (назви проєктів, прізвища в заголовках заявок). Для цього є окремий GLPI-користувач із обмеженим профілем.
- Рекомендація: окремий GLPI-користувач із обмеженим профілем і лише потрібними організаціями — друга лінія захисту.

## Приклади запитів
1. «Покажи мої відкриті заявки й що змінилося за сьогодні»
2. «Створи заявку від ivanov@… про непрацюючий принтер, категорія Друк, признач на мене»
3. «Підсумуй заявку #1234 і запропонуй рішення»
4. «Яка техніка закріплена за Петренком і чи були по ній заявки?»
5. «Знайди комп'ютер за серійним номером …»
6. «Звіт за листопад: заявки по організаціях і категоріях»
7. «Які заявки прострочені за SLA і на кому висять?»
8. «Прикріпи цей лог до заявки й додай коментар»

## Примітки щодо GLPI 11.0.7
- Опитування задоволеності (`TicketSatisfaction`) через REST не працює — в сервері не реалізовано.
- ID полів пошуку (12 статус, 15 дата відкриття, 18 SLA…) — стандартні; для нестандартних див. `list_search_options`.
- Шляхи API v2 не верифіковані на живому інстансі; за помилки сервер мовчки переходить на legacy.
