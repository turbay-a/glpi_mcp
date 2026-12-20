"""Text redaction for the `business` profile.

Replaces secrets, network topology and contact data with stable pseudonyms such as
`[внутр. IP 3fa9]`: the same value always gets the same tag (HMAC with a server secret), so a
reader can tell two mentions are the same host without learning it. Order of rules matters
(secrets first). Output is idempotent: scrub(scrub(x)) == scrub(x).
"""
from __future__ import annotations

import hmac
import ipaddress
import time
import unicodedata
from collections import Counter
from hashlib import sha256
from typing import Callable

import regex as re  # drop-in for `re`, but supports a matching timeout (ReDoS guard)

MAX_CHARS = 50_000   # longer strings are cut at whitespace; the dropped tail is never returned
BUDGET = 3.0         # seconds for one scrub() call; exceeded -> RedactionError (fail closed)


class RedactionError(RuntimeError):
    """Filter could not finish safely (timeout); the caller must not return the text."""

TLDS = (r"ua|com|net|org|io|dev|eu|ru|info|biz|cloud|app|tech|online|site|pro|me|co|"
        r"loc|local|lan|internal|corp|intra|home|ad|"
        r"page|xyz|link|top|club|store|shop|live|space|website|email|network|systems|services|"
        r"solutions|digital|media|group|agency|ltd|inc|gov|edu|us|ai|de|pl|fr|nl|uk|cz|sk|by|kz|md|ro|tv|ws")
# prefixes of hyphenated tokens that are NOT hostnames (standards, products, diseases...)
NOT_HOST = re.compile(r"(?i)^(?:cve|covid|iso|sha|utf|usb|tls|ssl|rfc|win|office|ipv|md5|gost|гост|wi)")


# Mask-tag labels are written in Ukrainian in the rules; other languages translate them here.
LABELS = {
    "en": {
        "IBAN": "IBAN", "SSH-ключ": "SSH key", "email": "email", "відбиток ключа": "key fingerprint",
        "ключ/сертифікат приховано": "key/certificate hidden", "ліцензійний ключ": "license key",
        "номер картки": "card number", "обліковий запис": "account", "телефон": "phone", "токен": "token",
        "хеш/ключ": "hash/key", "шлях": "path", "ідентифікатор": "identifier",
        "пароль приховано": "password hidden", "порт": "port", "секрет приховано": "secret hidden",
        "серійний номер": "serial number", "IPv6": "IPv6", "MAC": "MAC", "внутр. IP": "internal IP",
        "публ. IP": "public IP", "домен": "domain", "мережа": "network", "посилання": "link", "хост": "host",
        "технічний вивід приховано": "technical output hidden",
    },
    "ru": {
        "IBAN": "IBAN", "SSH-ключ": "SSH-ключ", "email": "email", "відбиток ключа": "отпечаток ключа",
        "ключ/сертифікат приховано": "ключ/сертификат скрыт", "ліцензійний ключ": "лицензионный ключ",
        "номер картки": "номер карты", "обліковий запис": "учётная запись", "телефон": "телефон",
        "токен": "токен", "хеш/ключ": "хеш/ключ", "шлях": "путь", "ідентифікатор": "идентификатор",
        "пароль приховано": "пароль скрыт", "порт": "порт", "секрет приховано": "секрет скрыт",
        "серійний номер": "серийный номер", "IPv6": "IPv6", "MAC": "MAC", "внутр. IP": "внутр. IP",
        "публ. IP": "публ. IP", "домен": "домен", "мережа": "сеть", "посилання": "ссылка", "хост": "хост",
        "технічний вивід приховано": "технический вывод скрыт",
    },
}
PERSON = {"uk": "Співробітник", "en": "Employee", "ru": "Сотрудник"}


# value after "password:": quoted string (may contain spaces) or one token
VAL = r"""("[^"\n]{1,200}"|'[^'\n]{1,200}'|«[^»\n]{1,200}»|“[^”\n]{1,200}”|\S+)"""
CREDLIKE = r"(?=\S{6,})(?=\S*[\d!@#$%^&*])"  # looks like a password: >=6 chars with a digit or symbol

_DEFANG = [
    # bounded quantifiers only: `\s*` at the start would be quadratic on long runs of spaces
    (re.compile(r"[ \t]?[\[(\{]\s{0,3}\.\s{0,3}[\])\}][ \t]?|[ \t]?[\[(]\s{0,3}dot\s{0,3}[\])][ \t]?", re.I), "."),
    (re.compile(r"[ \t]?[\[(]\s{0,3}(?:at|@)\s{0,3}[\])][ \t]?", re.I), "@"),
    (re.compile(r"\bhxxp(s?)\b", re.I), r"http\1"),
    (re.compile(r"\[\s{0,3}:\s{0,3}\]|\[\s{0,3}://\s{0,3}\]"), ":"),
]
_ND = re.compile(r"\p{Nd}")
_STRIP = re.compile(r"[\p{Cf}\p{Co}\p{Cs}\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def normalize(text: str) -> str:
    """Undo tricks that hide a secret from the rules: invisible/format characters, fullwidth and
    non-ASCII digits, compatibility forms, bracketed dots ("10[.]1[.]2[.]3"), hxxp, "[at]"."""
    if not text.isascii():
        text = unicodedata.normalize("NFKC", text)
        text = _ND.sub(lambda m: str(unicodedata.decimal(m.group(0))), text)
    text = _STRIP.sub("", text)
    for rx, to in _DEFANG:
        text = rx.sub(to, text)
    return text


def _luhn(digits: str) -> bool:
    d = [int(c) for c in digits][::-1]
    return (sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0


class Redactor:
    def __init__(self, salt: str, keep_domains: tuple[str, ...] = (), lang: str = "uk"):
        self.lang = lang if lang in PERSON else "uk"
        self._labels = LABELS.get(self.lang, {})
        self._salt = salt.encode()
        self.keep = tuple(d.strip().lower().lstrip(".") for d in keep_domains if d.strip())
        self.counts: Counter = Counter()
        self._rules = self._build()

    # -- helpers -----------------------------------------------------------
    def tag(self, label: str, value: str) -> str:
        h = hmac.new(self._salt, value.lower().encode(), sha256).hexdigest()[:4]
        self.counts[label] += 1
        return f"[{self._labels.get(label, label)} {h}]"

    def mark(self, label: str) -> str:
        self.counts[label] += 1
        return f"[{self._labels.get(label, label)}]"

    def pseudonym(self, kind: str, value: str) -> str:
        return hmac.new(self._salt, f"{kind}:{value}".encode(), sha256).hexdigest()[:4]

    # -- rules -------------------------------------------------------------
    def _build(self) -> list[tuple[re.Pattern, Callable[[re.Match], str]]]:
        R: list[tuple[re.Pattern, Callable[[re.Match], str]]] = []

        def add(rx: str, fn: Callable[[re.Match], str], flags: int = 0) -> None:
            R.append((re.compile(rx, flags), fn))

        # 1. key material and tokens
        add(r"-----BEGIN [A-Z ]+-----[\s\S]*?(?:-----END [A-Z ]+-----|$)", lambda m: self.mark("ключ/сертифікат приховано"))
        add(r"\bssh-(?:rsa|ed25519|dss)\s+AAAA\S+|\becdsa-sha2-\S+\s+AAAA\S+", lambda m: self.mark("SSH-ключ"))
        add(r"\bSHA256:[A-Za-z0-9+/]{43}=?|\bMD5:(?:[0-9a-f]{2}:){15}[0-9a-f]{2}", lambda m: self.mark("відбиток ключа"), re.I)
        add(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}", lambda m: self.mark("токен"))
        add(r"\bBearer\s+[A-Za-z0-9._~+/=-]{16,}", lambda m: self.mark("токен"), re.I)
        add(r"\b(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[abp]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,}"
            r"|AIza[0-9A-Za-z_-]{30,}|glpat-[A-Za-z0-9_-]{15,})", lambda m: self.mark("токен"))

        # 2. URLs (may carry credentials / tokens) -> one tag, host hidden
        add(r"\b[a-z][a-z0-9+.-]{1,12}://[^\s<>\"')]+", lambda m: self.tag("посилання", m.group(0)), re.I)

        # 3. credentials by context: keyword + separator + value (value may be on the next line)
        pw = r"(?:парол\w*|password|passwd|pwd|pass)"
        sec = (r"(?:api[_ -]?key|secret|token|токен|ключ|private[_ ]?key|access[_ ]?key|client[_ ]?secret"
               r"|секрет\w*|psk|pre-?shared(?:[ -]key)?|community)")
        for kw, label in ((pw, "пароль приховано"), (sec, "секрет приховано")):
            # keyword [for X] + separator (:, =, dash, quote after the keyword) + value (token or quoted string)
            add(rf"(\b{kw}(?:\s+(?:для|for)\s+\S+)?(?:[\"']?\s*[:=]\s*|\s+[-–—]\s+|\s+(?=[\"'«“])))(?!\[){VAL}",
                lambda m, label=label: f"{m.group(1)}{self.mark(label)}", re.I)
            # "password is X", "новий пароль на X": only when the value looks like a credential
            add(rf"(\b{kw}(?:\s+(?:для|for)\s+\S+)?\s+(?:is|was|це|это|є|на|стал[аио]?|тепер|now)\s+)(?!\[){CREDLIKE}{VAL}",
                lambda m, label=label: f"{m.group(1)}{self.mark(label)}", re.I)

        add(rf"(\b(?:login|логін|логин|username|userid|uid)[\"']?\s*[:=]\s*)(?!\[){VAL}",
            lambda m: f"{m.group(1)}{self.mark('обліковий запис')}", re.I)

        # 4. contact data
        add(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+", lambda m: self.mark("email"))
        add(r"(?<!\d)(?:\+?38)?[\s-]?\(?0\d{2}\)?[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}(?!\d)", self._phone)
        add(r"(?<!\d)(?:\+7|8)[\s-]?\(?\d{3}\)?[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}(?!\d)", self._phone)  # RU/KZ
        add(r"\bUA\d{2}(?:\s?\d{4}){5}\s?\d{0,3}\b", lambda m: self.mark("IBAN"))
        add(r"(?<![\d.])(?:\d[ -]?){15}\d(?!\d)", self._card)
        add(r"((?:єдрпоу|едрпоу|іпн|ипн|инн|рнокпп|огрн|снилс|кпп)\D{0,12})\d{8,15}",
            lambda m: f"{m.group(1)}{self.mark('ідентифікатор')}", re.I)

        # 5. network topology
        add(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?(?![\d]|\.\d)", self._ipv4)
        add(r"(?<![\w:])[0-9a-f:]{3,39}(?![\w:])", self._ipv6, re.I)
        add(r"\b(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}\b", lambda m: self.tag("MAC", m.group(0)), re.I)
        add(r"\\\\[\w.$-]+\\[^\s]+|\b[A-Za-z]:\\[^\s]+|(?<![\w:/.])/(?:etc|var|opt|home|usr|root|srv|mnt|data|bin|tmp)/[^\s]+",
            lambda m: self.mark("шлях"))
        add(r"\b[A-Za-z][\w-]{1,15}\\[A-Za-z][\w.-]{1,30}\b", lambda m: self.mark("обліковий запис"))
        add(rf"(?<![A-Za-z0-9-])(?<![A-Za-z0-9-]\.)(?:[a-z0-9][a-z0-9-]*\.)+(?:{TLDS})\b", self._domain, re.I)
        add(r"\b(?:srv|server|sql|dc|db|web|app|fw|sw|rtr|nas|esx|vm|pve|k8s|kube|hv|mail|exch|mx|bk|dns|ntp|vpn)"
            r"[-_]?[\w-]*\d[\w-]*\b", lambda m: self.tag("хост", m.group(0)), re.I)
        add(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", lambda m: self.mark("ідентифікатор"), re.I)
        # host-like names without a known prefix: B1-P-DC-REPL, PL-SH52-BUH09, RODC01, rdp-worker03
        add(r"(?<![\w\[-])(?=[A-Za-z0-9-]*\d)(?=(?:[A-Za-z0-9-]*[A-Za-z]){2})[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+(?![\w-])"
            r"|(?<![\w\[-])[A-Z]{4,}\d{1,4}(?!\w)", self._hostname)
        add(r"(?<![A-Za-z0-9\])])([A-Za-z0-9\])]+):(\d{2,5})\b", self._hostport)
        add(r"(?<![\w-])(-p|-P|--port)\s+\d{2,5}\b", lambda m: f"{m.group(1)} {self.mark('порт')}")
        add(r"(\b(?:порт\w*|port)\s*:?\s*)\d{2,5}\b", lambda m: f"{m.group(1)}{self.mark('порт')}", re.I)

        # 6. opaque blobs (hashes, signatures, base64)
        add(r"(?<![0-9A-Za-z])[0-9a-fA-F]{32,}(?![0-9A-Za-z])", lambda m: self.mark("хеш/ключ"))
        add(r"(?<![A-Za-z0-9+/\[])(?=[A-Za-z0-9+/]*[A-Z])(?=[A-Za-z0-9+/]*[a-z])(?=[A-Za-z0-9+/]*\d)"
            r"[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/])", lambda m: self.mark("хеш/ключ"))
        add(r"\b[A-Z0-9]{5}(?:-[A-Z0-9]{5}){3,5}\b", lambda m: self.mark("ліцензійний ключ"))
        add(r"((?:s/?n|serial|серійн\w+(?:\s+номер)?|серийн\w+(?:\s+номер)?|с/н)\s*[:#№-]?\s*)[A-Z0-9-]{6,}",
            lambda m: f"{m.group(1)}{self.mark('серійний номер')}", re.I)
        return R

    # -- callbacks ---------------------------------------------------------
    def _phone(self, m: re.Match) -> str:
        return self.mark("телефон") if len(re.sub(r"\D", "", m.group(0))) >= 9 else m.group(0)

    def _card(self, m: re.Match) -> str:
        return self.mark("номер картки") if _luhn(re.sub(r"\D", "", m.group(0))) else m.group(0)

    def _ipv4(self, m: re.Match) -> str:
        v = m.group(0)
        addr, _, prefix = v.partition("/")
        octets = [int(o) for o in addr.split(".")]
        if len(octets) != 4 or max(octets) > 255:
            return v
        addr = ".".join(map(str, octets))  # "010.001.002.003" must not slip past ip_address()
        v = addr + (f"/{prefix}" if prefix else "")
        try:
            ip = ipaddress.ip_address(addr)
        except ValueError:
            return v
        if addr.startswith(("0.", "255.")) or addr.endswith(".0.0.0"):
            return v  # masks / version-like noise
        before = m.string[max(0, m.start() - 12):m.start()].lower()
        if re.search(r"(version|верс[іи]\w*|ver\.?|\bv)\s*$", before):
            return v
        if prefix:
            return self.tag("мережа", v)
        return self.tag("внутр. IP" if ip.is_private else "публ. IP", addr)

    def _ipv6(self, m: re.Match) -> str:
        v = m.group(0)
        if v.count(":") < 2:
            return v
        try:
            ipaddress.IPv6Address(v)
        except ValueError:
            return v
        return self.tag("IPv6", v)

    def _domain(self, m: re.Match) -> str:
        v = m.group(0)
        low = v.lower()
        if any(low == k or low.endswith("." + k) for k in self.keep):
            return v
        if re.fullmatch(r"\d+(?:\.\d+)+", v):
            return v
        return self.tag("домен", v)

    def _hostname(self, m: re.Match) -> str:
        v = m.group(0)
        if len(v) < 5 or NOT_HOST.match(v) or re.fullmatch(r"[\d-]+", v):
            return v
        return self.tag("хост", v)

    def _hostport(self, m: re.Match) -> str:
        host = m.group(1)
        port = m.group(2)
        if len(port) == 2 and int(port) <= 59 and re.search(r"(?:^|[^0-9A-Za-z])\d{1,2}$|\dT\d{1,2}$", host):
            return m.group(0)  # a time like 16:40 or 2026-12-10T12:30
        return f"{host}:{self.mark('порт')}"

    # -- public ------------------------------------------------------------
    def scrub(self, text: str, budget: float = BUDGET) -> str:
        if not text:
            return text
        if len(text) > MAX_CHARS:  # cut at whitespace; the dropped tail is never shown, so nothing leaks
            text = (text[:MAX_CHARS].rsplit(None, 1) or [""])[0] + " […]"
        text = normalize(text)
        deadline = time.monotonic() + budget
        try:
            for rx, fn in self._rules:
                left = deadline - time.monotonic()
                if left <= 0:
                    raise TimeoutError
                text = rx.sub(fn, text, timeout=left)
        except TimeoutError:
            self.counts["timeout"] += 1
            raise RedactionError("redaction timed out") from None
        return text

    def scrub_obj(self, obj):
        """Scrub every string (and dict key) in a JSON-like structure."""
        if isinstance(obj, str):
            return self.scrub(obj)
        if isinstance(obj, list):
            return [self.scrub_obj(x) for x in obj]
        if isinstance(obj, dict):
            return {self.scrub(k) if isinstance(k, str) else k: self.scrub_obj(v) for k, v in obj.items()}
        return obj
