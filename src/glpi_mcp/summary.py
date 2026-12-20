"""Short, safe ticket description: strip boilerplate, redact the WHOLE text, then truncate.

Truncating before redaction could cut a secret in half (e.g. an IP prefix) and defeat the rules.
"""
from __future__ import annotations

import re

from .formatting import clean
from .redact import Redactor, RedactionError

RAW_LIMIT = 8000  # only the head of a huge text is needed; cut at whitespace so no token is split

_CHAT_HEAD = re.compile(r"(?im)^(?:розмова в .*|разговор в .*|користувач:.*|пользователь:.*|email:.*|початок:.*|начало:.*|=+)\s*$")
_CHAT_SYS = re.compile(r"(?im)^\s*\[\d{1,2}:\d{2}\]\s*\((?:система|системное|system)\).*$")
_STAMP = re.compile(r"\[\d{1,2}:\d{2}(?::\d{2})?\]\s*")
_QUOTE = re.compile(
    r"(?im)^\s*(?:-{2,}\s*original message\s*-{2,}|from:|від:|от:|sent:|надіслано:|отправлено:|to:|кому:|"
    r"on .{5,80} wrote:|.{3,60}\bнаписа[вл]\(?а?\)?:)")


def _dumpish(line: str) -> bool:
    s = line.strip()
    if len(s) < 20:
        return False
    letters = sum(ch.isalpha() or ch.isspace() for ch in s)
    return (len(s) - letters) / len(s) > 0.35


def _collapse_dumps(text: str, redactor: Redactor | None = None) -> str:
    out: list[str] = []
    run = 0
    for ln in text.split("\n"):
        if _dumpish(ln):
            run += 1
            if run == 3:
                out.append(redactor.mark("технічний вивід приховано") if redactor else "[технічний вивід приховано]")
            if run >= 3:
                continue
            out.append(ln)
        else:
            run = 0
            out.append(ln)
    return "\n".join(out)


def _truncate(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    cut = text[:limit].rsplit(" ", 1)[0]
    if cut.rfind("[") > cut.rfind("]"):  # do not cut inside a [mask tag]
        cut = cut[:cut.rfind("[")].rstrip()
    return cut + "…"


def short_description(raw: str | None, redactor: Redactor | None, limit: int = 400) -> str | None:
    if not raw:
        return None
    text = clean(raw, limit=10**7)
    if len(text) > RAW_LIMIT:
        text = (text[:RAW_LIMIT].rsplit(None, 1) or [""])[0]
    text = _CHAT_SYS.sub("", _CHAT_HEAD.sub("", text))
    text = _STAMP.sub("", text)
    m = _QUOTE.search(text)
    if m and m.start() > 40:  # keep a header-only message, cut a quoted chain below the first part
        text = text[:m.start()]
    text = _collapse_dumps(text, redactor)
    if redactor is not None:
        try:
            text = redactor.scrub(text)
        except RedactionError:
            return "[опис приховано: текст надто складний для безпечного очищення]"
    text = re.sub(r"\s+", " ", text).strip()
    return _truncate(text, limit) or None
