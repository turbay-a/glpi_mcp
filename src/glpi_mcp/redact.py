"""Text redaction for the `business` profile.

Replaces secrets, network topology and contact data with stable pseudonyms such as
`[внутр. IP 3fa9]`: the same value always gets the same tag (HMAC with a server secret), so a
reader can tell two mentions are the same host without learning it. Order of rules matters
(secrets first). Output is idempotent: scrub(scrub(x)) == scrub(x).
"""
from __future__ import annotations

import hmac
import ipaddress
import re
from collections import Counter
from hashlib import sha256
from typing import Callable

TLDS = (r"ua|com|net|org|io|dev|eu|ru|info|biz|cloud|app|tech|online|site|pro|me|co|"
        r"loc|local|lan|internal|corp|intra|home|ad|"
        r"page|xyz|link|top|club|store|shop|live|space|website|email|network|systems|services|"
        r"solutions|digital|media|group|agency|ltd|inc|gov|edu|us|ai|de|pl|fr|nl|uk|cz|sk|by|kz|md|ro|tv|ws")
# prefixes of hyphenated tokens that are NOT hostnames (standards, products, diseases...)
NOT_HOST = re.compile(r"(?i)^(?:cve|covid|iso|sha|utf|usb|tls|ssl|rfc|win|office|ipv|md5|gost|гост|wi)")


def _luhn(digits: str) -> bool:
    d = [int(c) for c in digits][::-1]
    return (sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])) % 10 == 0


class Redactor:
    def __init__(self, salt: str, keep_domains: tuple[str, ...] = ()):
        self._salt = salt.encode()
        self.keep = tuple(d.strip().lower().lstrip(".") for d in keep_domains if d.strip())
        self.counts: Counter = Counter()
        self._rules = self._build()

    # -- helpers -----------------------------------------------------------
    def tag(self, label: str, value: str) -> str:
        h = hmac.new(self._salt, value.lower().encode(), sha256).hexdigest()[:4]
        self.counts[label] += 1
        return f"[{label} {h}]"

    def mark(self, label: str) -> str:
        self.counts[label] += 1
        return f"[{label}]"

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
        add(r"\b(парол\w*|password|passwd|pwd|pass)(\s*[:=]\s*|\s+[-–—]\s+)(?!\[)(\S+)",
            lambda m: f"{m.group(1)}{m.group(2)}{self.mark('пароль приховано')}", re.I)
        add(r"\b(api[_ -]?key|secret|token|токен|ключ|private[_ ]?key|access[_ ]?key|client[_ ]?secret"
            r"|секрет\w*|psk|pre-?shared(?:[ -]key)?|community)(\s*[:=]\s*|\s+[-–—]\s+)(?!\[)(\S+)",
            lambda m: f"{m.group(1)}{m.group(2)}{self.mark('секрет приховано')}", re.I)

        add(r"\b(login|логін|логин|username|userid|uid)(\s*[:=]\s*)(?!\[)(\S+)",
            lambda m: f"{m.group(1)}{m.group(2)}{self.mark('обліковий запис')}", re.I)

        # 4. contact data
        add(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", lambda m: self.mark("email"))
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
        add(rf"\b(?:[a-z0-9][a-z0-9-]*\.)+(?:{TLDS})\b", self._domain, re.I)
        add(r"\b(?:srv|server|sql|dc|db|web|app|fw|sw|rtr|nas|esx|vm|pve|k8s|kube|hv|mail|exch|mx|bk|dns|ntp|vpn)"
            r"[-_]?[\w-]*\d[\w-]*\b", lambda m: self.tag("хост", m.group(0)), re.I)
        add(r"\b[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b", lambda m: self.mark("ідентифікатор"), re.I)
        # host-like names without a known prefix: B1-P-DC-REPL, PL-SH52-BUH09, RODC01, rdp-worker03
        add(r"(?<![\w\[-])(?=[A-Za-z0-9-]*\d)(?=(?:[A-Za-z0-9-]*[A-Za-z]){2})[A-Za-z0-9]+(?:-[A-Za-z0-9]+)+(?![\w-])"
            r"|(?<![\w\[-])[A-Z]{4,}\d{1,4}(?!\w)", self._hostname)
        add(r"([A-Za-z0-9\])]+):(\d{2,5})\b", self._hostport)
        add(r"(\bпорт\w*\s*:?\s*)\d{2,5}\b", lambda m: f"{m.group(1)}{self.mark('порт')}", re.I)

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
    def scrub(self, text: str) -> str:
        if not text:
            return text
        for rx, fn in self._rules:
            text = rx.sub(fn, text)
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
