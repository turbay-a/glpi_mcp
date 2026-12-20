# v1.1.0 — Security hardening, bearer-token HTTP mode, Docker, English/Russian docs

## glpi-mcp v1.1.0

A security-focused release. It closes a set of issues found in a review of the server (filter bypasses, denial of service, arbitrary file read, secret exposure), adds a network mode protected by bearer tokens, and ships Docker and multilingual documentation. **Upgrading from 1.0.0 is recommended for everyone, and required before exposing the `business` profile to other people.** Read [SECURITY.md](SECURITY.md).

### Security fixes
- **ReDoS in the redaction filter (high).** A single 40 KB string froze the filter for 13 s, larger ones indefinitely, so any ticket author could stall the business server. Rules are now linear, each call has a hard 3 s budget (on timeout nothing is returned), strings are capped at 50,000 characters and the filter runs off the event loop.
- **Filter bypasses (high).** Leading zeros in IPs, zero-width characters, fullwidth/Arabic digits, `10[.]1[.]2[.]3`, `[at]`, `hxxp`, quoted/JSON passwords, "password is …", `-p 2222` are now masked.
- **`attach_document` could read any local file (high, admin).** It is now off by default and confined to `GLPI_UPLOAD_DIR` (symlinks and `..` resolved).
- **Generic tools could expose credentials (high, admin).** `User`, `Config`, `AuthLDAP`, `MailCollector` and similar itemtypes are denied; fields named like passwords/tokens/secrets are blanked.
- **Search as an oracle (medium, business).** Text search is title-only, plain words only, rate limited; it can no longer be used to guess hidden IPs or passwords.
- **Error text bypassed the filter (medium, business).** Clients now get only a safe code, details stay in the server log.
- Truncation before redaction, unvalidated `itemtype`/`id`/criteria keys, missing bounds on limits and text length, invisible Unicode and terminal escapes in ticket text. All fixed.

### New
- **Bearer-token authentication** for network access: `glpi-mcp token`, `glpi-mcp --http`. Tokens are stored as SHA-256, compared in constant time, failed logins are rate limited, the token name is written to the audit log. The server refuses to start without tokens.
- **Docker**: `Dockerfile`, `compose.yaml` (stdio and HTTP services), non-root, read-only, health check.
- **Redaction labels in English or Russian** (`GLPI_REDACT_LANG`), Russian-language rules (ИНН, ОГРН, СНИЛС, `+7` phones, Teams chat headers).
- **Short ticket description** (`summary`) in the business profile.
- **README in English and Russian**, filter configuration guide, `SECURITY.md`.
- New settings: `GLPI_UPLOAD_DIR`, `GLPI_DISABLED_TOOLS`, `GLPI_RATE_LIMIT`, `GLPI_MCP_*` (see `.env.example`).

### Upgrade notes
- `attach_document` no longer appears until you set `GLPI_UPLOAD_DIR`; `file_path` is now relative to that folder.
- Generic tools (`get_item`, `glpi_search`) refuse credential-bearing itemtypes such as `User`; use `find_user` / `get_user_overview`.
- Business text search accepts only short plain words; queries containing `. : @ /` or long digit runs are rejected.
- New dependency: `regex`.
- Targets GLPI 12.0.0 (legacy REST is also compatible with 11.x).

### Known limitations
See [SECURITY.md](SECURITY.md) for the full list. Main ones: the filter is regex based (names in free text, keyword-less passwords, look-alike letters are not caught); prompt injection cannot be fully prevented in the `admin` profile, so use read-only mode or disable write tools; write tools were tested against mocks, not a live GLPI.

<details>
<summary>Українською</summary>

## glpi-mcp v1.1.0

Реліз, присвячений безпеці. Він закриває проблеми, знайдені під час перевірки сервера (обходи фільтра, відмова в обслуговуванні, читання довільних файлів, витік секретів), додає мережевий режим із bearer-токенами, Docker і документацію кількома мовами. **Оновлення з 1.0.0 рекомендоване всім і обов'язкове перед тим, як давати доступ до профілю `business` іншим людям.** Читайте [SECURITY.md](SECURITY.md).

### Виправлення безпеки
- **ReDoS у фільтрі (висока).** Один рядок у 40 КБ вішав фільтр на 13 с, більші назавжди, тож автор заявки міг зупинити бізнес-сервер. Правила тепер лінійні, на виклик є жорсткий бюджет 3 с (за таймаутом нічого не віддається), рядки обмежені 50 000 символів, фільтр працює поза циклом подій.
- **Обходи фільтра (висока).** Тепер маскуються нулі в IP, невидимі символи, повноширинні й арабські цифри, `10[.]1[.]2[.]3`, `[at]`, `hxxp`, паролі в лапках і JSON, «password is …», `-p 2222`.
- **`attach_document` читав будь-який локальний файл (висока, admin).** Тепер вимкнено за замовчуванням і обмежено текою `GLPI_UPLOAD_DIR` (symlink і `..` розкриваються).
- **Універсальні інструменти могли віддавати облікові дані (висока, admin).** `User`, `Config`, `AuthLDAP`, `MailCollector` та подібні заборонені, поля з іменами на кшталт password/token/secret приховуються.
- **Пошук як оракул (середня, business).** Пошук лише за назвою, лише прості слова, з лімітом запитів: приховані IP чи паролі вгадати не можна.
- **Текст помилок обходив фільтр (середня, business).** Клієнт бачить лише безпечний код, подробиці в журналі сервера.
- Обрізання до фільтра, непідтверджені `itemtype`/`id`/ключі criteria, відсутні межі `limit` і довжин, невидимий Unicode та керівні символи в тексті заявок: усе виправлено.

### Нове
- **Bearer-автентифікація** для мережевого доступу: `glpi-mcp token`, `glpi-mcp --http`. Токени зберігаються як SHA-256, порівнюються за сталий час, невдалі входи обмежуються, ім'я токена пишеться в журнал аудиту. Без токенів сервер не стартує.
- **Docker**: `Dockerfile`, `compose.yaml` (stdio і HTTP), не root, read-only, health check.
- **Мітки фільтра англійською чи російською** (`GLPI_REDACT_LANG`), російські правила (ИНН, ОГРН, СНИЛС, телефони `+7`, шапки чатів Teams).
- **Короткий опис заявки** (`summary`) у профілі business.
- **README англійською й російською**, посібник із налаштування фільтра, `SECURITY.md`.
- Нові налаштування: `GLPI_UPLOAD_DIR`, `GLPI_DISABLED_TOOLS`, `GLPI_RATE_LIMIT`, `GLPI_MCP_*` (див. `.env.example`).

### Примітки щодо оновлення
- `attach_document` з'явиться лише після встановлення `GLPI_UPLOAD_DIR`, `file_path` тепер відносно цієї теки.
- Універсальні інструменти (`get_item`, `glpi_search`) відмовляють для itemtype з обліковими даними, як `User`; користуйтесь `find_user` / `get_user_overview`.
- Пошук за текстом у business приймає лише короткі прості слова, запити з `. : @ /` чи довгими числами відхиляються.
- Нова залежність: `regex`.
- Орієнтовано на GLPI 12.0.0 (legacy REST сумісний і з 11.x).

### Відомі обмеження
Повний список у [SECURITY.md](SECURITY.md). Головні: фільтр на регулярних виразах (імена у вільному тексті, паролі без ключового слова, літери-двійники не ловляться); prompt injection в профілі `admin` повністю не усунути, тож використовуйте режим лише читання або вимикайте інструменти запису; запис перевірено на моках, не на живому GLPI.

</details>
