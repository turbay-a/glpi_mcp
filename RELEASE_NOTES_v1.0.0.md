# v1.0.0 — GLPI MCP: tickets, inventory, reports and a safe profile for business users

## glpi-mcp v1.0.0

First stable release of an MCP server for **GLPI 12**. It lets Claude (Code, Desktop) and other MCP clients work with GLPI: tickets, inventory, users and reports. A separate `business` profile returns redacted data, so people outside IT can be given access safely.

### Features

**Helpdesk**
- Ticket search and full card (names instead of IDs, timeline, participants, documents).
- Create and update tickets, assign, add followups, tasks, solutions and attachments.

**Inventory / CMDB**
- Search and view assets, locations, states; update an asset.

**Users and organizations**
- Find a user, overview (groups, tickets, assigned equipment), entities, groups.

**Reports**
- Ticket statistics for a period, SLA overdue tickets, backlog by age and assignee.

**Generic read-only tools**
- `glpi_search`, `get_item`, `list_search_options` for any item type.

### `business` profile

`GLPI_PROFILE=business` is read-only: ticket metadata and a short description (`summary`) only.
- Every response goes through a redaction filter. It replaces passwords, keys and tokens, IPs and networks, domains and URLs, hostnames, paths, emails, phone numbers, tax IDs and serial numbers with stable tags such as `[внутр. IP 3fa9]`.
- The filter understands Ukrainian, Russian and English.
- Fail-closed: if the filter fails, nothing is returned. Every call is written to an audit log (stderr).
- The filter is configurable via `.env` and rules in `redact.py`. See the README.

### Safety
- Deletion is not supported at all (there is no `delete` method).
- `GLPI_READ_ONLY=1` disables every write tool.
- Secrets live only in `.env`, which is git-ignored.

### Install
Python 3.10+, `pip install -e .`, fill in `.env` (GLPI URL, user token, app token), connect via `.mcp.json`. Details in the [README](README.md).

### Known limitations
- The filter is regex-based: **personal names and project names in free text are not masked**. For business access, use a dedicated GLPI user with a restricted profile as a second line of defence.
- The filter was validated on a real corpus of Ukrainian tickets. The Russian rules are covered by unit tests only.
- Write tools were tested against mocks, not against a live GLPI.
- The GLPI API v2 integration is experimental and falls back to the legacy REST API on error.
- `TicketSatisfaction` is not implemented: it did not work through REST in GLPI 11.0.7, and this was not re-checked on 12.0.0.
- Tested on GLPI 12.0.0 (read-only tools, API v2 timeline). The legacy REST API is also compatible with 11.x.

<details>
<summary>Українською</summary>

## glpi-mcp v1.0.0

Перший стабільний реліз MCP-сервера для **GLPI 12**. Дає Claude (Code, Desktop) та іншим MCP-клієнтам доступ до GLPI: заявки, інвентар, користувачі, звіти. Окремий профіль `business` віддає дані з обезличенням, щоб до них можна було допустити людей, які не працюють з ІТ.

### Можливості

**Helpdesk**
- Пошук і картка заявки (імена замість номерів, хронологія, учасники, документи).
- Створення й оновлення заявок, призначення, коментарі, задачі, рішення, вкладення.

**Інвентар / CMDB**
- Пошук і картка техніки, локації, стани, оновлення активу.

**Люди й організації**
- Пошук користувача, огляд (групи, заявки, техніка), організації, групи.

**Звіти**
- Статистика за період, прострочені за SLA, backlog за віком і виконавцями.

**Універсальні інструменти (читання)**
- `glpi_search`, `get_item`, `list_search_options` для будь-якого типу об'єктів.

### Профіль `business`

`GLPI_PROFILE=business` — тільки читання метаданих і короткий опис заявок (`summary`).
- Усі відповіді проходять через фільтр обезличення. Він замінює паролі, ключі й токени, IP і мережі, домени й URL, імена хостів, шляхи, email, телефони, ІПН і серійні номери на стабільні мітки на кшталт `[внутр. IP 3fa9]`.
- Фільтр розуміє українську, російську й англійську.
- Якщо фільтр дав збій, відповідь не віддається. Кожен виклик записується в аудит (stderr).
- Фільтр налаштовується через `.env` і правила в `redact.py`. Інструкція є в README.

### Безпека
- Видалення не підтримується взагалі (методу `delete` немає).
- `GLPI_READ_ONLY=1` вимикає всі інструменти запису.
- Секрети зберігаються тільки в `.env` (він у `.gitignore`).

### Встановлення
Python 3.10+, `pip install -e .`, заповнити `.env` (URL GLPI, user token, app token), підключити через `.mcp.json`. Докладно в [README](README.md).

### Відомі обмеження
- Фільтр працює на регулярних виразах: **прізвища та назви проєктів у вільному тексті не маскуються**. Для бізнес-доступу рекомендується окремий GLPI-користувач з обмеженим профілем.
- Фільтр перевірено на реальному корпусі українських заявок. Російські правила покриті лише тестами.
- Запис (створення заявок тощо) перевірено на моках, на живому GLPI не перевірявся.
- Новий API v2 експериментальний: при помилці сервер переходить на legacy REST.
- `TicketSatisfaction` не реалізовано: у GLPI 11.0.7 воно через REST не працювало, на 12.0.0 це не перевірялось.
- Протестовано на GLPI 12.0.0 (інструменти читання, таймлайн API v2). Legacy REST сумісний і з 11.x.

</details>
