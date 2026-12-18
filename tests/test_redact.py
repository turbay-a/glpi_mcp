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
