import pytest

from glpi_mcp.redact import Redactor

R = Redactor("test-salt", keep_domains=("ueex.com.ua",))

CASES = [
    ("Тимчасовий пароль:\naa9!aaa9*aaa9#aa після", "aa9!aaa9"),
    ("Login: prozorro Pass: Secr3t!@# Бекапи", "Secr3t"),
    ("сервер 10.9.15.4 порт 3389 і 8.8.8.8", "10.9.15.4"),
    ("мережа 10.20.0.0/24 та 185.12.3.4:443", "10.20.0.0"),
    ("пишіть на i.nechyporenko@secondcontrol.com.ua або +380 67 123 45 67", "secondcontrol"),
    ("зайди на https://portal.corp.example.com/x?token=abcdef123456", "portal"),
    ("host db-prod-01.uub.loc недоступний", "uub.loc"),
    ("ssh root@10.0.0.5 -i key", "10.0.0.5"),
    ("Логин: ivanov.i Пароль: Qw3rty!9x выдан", "Qw3rty"),
    ("Логин: ivanov.i Пароль: Qw3rty!9x выдан", "ivanov.i"),
    ("секрет: abcd1234efgh и ключ - zz99yy88", "abcd1234"),
    ("звоните +7 (495) 123-45-67 или 8 916 123 45 67", "123-45-67"),
    ("ИНН 7707083893 и ОГРН 1027700132195", "7707083893"),
    ("серийный номер: ABC123456789", "ABC123456789"),
    ("сервер 192.168.1.10 порт 3389, подключитесь по RDP", "192.168.1.10"),
    ("ключ: AKIAABCDEFGHIJKLMNOP", "AKIA"),
    ("\\\\fileserver\\share\\hr та C:\\Users\\bob\\x", "fileserver"),
    ("mac aa:bb:cc:dd:ee:ff ok", "aa:bb:cc"),
]


@pytest.mark.parametrize("text,leak", CASES)
def test_secret_removed(text, leak):
    assert leak not in R.scrub(text)


def test_idempotent_and_stable():
    t = "Сервер 10.9.15.4 і 10.9.15.4, пароль: Abc12345!, https://x.example.com/a"
    once = R.scrub(t)
    assert R.scrub(once) == once
    assert once.count(R.tag("внутр. IP", "10.9.15.4")) == 2  # same value -> same tag


def test_no_false_positives_on_plain_text():
    for t in ["Зустріч о 16:40, версія 1.2.3.4 готова", "Наталія просить доступ до Teams",
              "Звільнення співробітника з 18-12-2026", "Прошу видалити агента McAfee на серверах",
              "Налаштувати нормалізований деплой, ТТН 59001875875808"]:
        assert R.scrub(t) == t


def test_kept_domain():
    assert "ueex.com.ua" in R.scrub("портал ueex.com.ua працює")
    assert "other.com.ua" not in R.scrub("портал other.com.ua працює")


def test_times_and_timestamps_survive():
    for t in ["о 16:40 і 8:15", "2026-12-10T12:30:45Z", "[12.08.2024 8:45] привіт"]:
        assert R.scrub(t) == t


def test_ipv6_and_login_and_port():
    out = R.scrub("адреса 2606:4700::6814:23db та fe80::1, Login: prozorro, сервіс host.example.com:8443 і srv1:22")
    for leak in ("2606", "fe80", "prozorro", "8443", ":22"):
        assert leak not in out


def test_url_with_brackets_fully_masked():
    out = R.scrub("див. https://x.example.com/a[1]/click/AbCdEf123 далі")
    assert "click" not in out and "AbCdEf" not in out


def test_hostnames_guids_and_new_tlds():
    out = R.scrub("DC B1-P-DC-REPL, RODC01, PL-SH52-BUH09, rdp-worker03, "
                  "frosty-margulis.135-181-60-19.plesk.page, id 314069f8-5139-4abd-8ba4-c9589e98d960")
    for leak in ("B1-P", "RODC", "SH52", "worker03", "plesk", "314069f8"):
        assert leak not in out


def test_hostname_rule_leaves_standards_and_plain_words():
    for t in ["CVE-2024-1234 та COVID-19", "Wi-Fi і e-mail, back-end", "дата 2026-12-10, тел. 44-5",
              "використати UTF-8 і TLS-1.2", "Windows-11 та Office-365"]:
        assert R.scrub(t) == t, R.scrub(t)


@pytest.mark.parametrize("lang,expect", [
    ("uk", "[внутр. IP"), ("en", "[internal IP"), ("ru", "[внутр. IP")])
def test_label_language(lang, expect):
    r = Redactor("s", lang=lang)
    assert expect in r.scrub("сервер 10.1.2.3")


def test_english_labels_idempotent_and_no_leak():
    r = Redactor("s", lang="en")
    text = "login: bob password: Secr3t!x host db-prod-01.corp.local ip 10.1.2.3 port 8443 mail a@b.com"
    out = r.scrub(text)
    for leak in ("Secr3t", "10.1.2.3", "corp.local", "8443", "a@b.com", "bob"):
        assert leak not in out
    assert "[password hidden]" in out and "[internal IP" in out
    assert r.scrub(out) == out
