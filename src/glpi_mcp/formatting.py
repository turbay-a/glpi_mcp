from __future__ import annotations

import html
import json
import re
from typing import Any

TICKET_STATUS = {1: "Новий", 2: "В роботі (призначений)", 3: "В роботі (запланований)",
                 4: "Очікує", 5: "Вирішений", 6: "Закритий"}
TICKET_TYPE = {1: "Інцидент", 2: "Запит"}
PRIORITY = {1: "Дуже низький", 2: "Низький", 3: "Середній", 4: "Високий", 5: "Дуже високий", 6: "Критичний"}

_TAG = re.compile(r"<[^>]+>")
_BR = re.compile(r"<\s*(br|/p|/div|/li)\s*/?>", re.I)


# zero-width / bidi / format characters and the Unicode "tag" block: used to hide instructions
# from a human reader while a model still reads them
_INVISIBLE = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\u206a-\u206f\ufeff\U000e0000-\U000e007f]")


def clean(value: Any, limit: int = 3000) -> Any:
    """HTML (often entity-escaped in GLPI) -> plain text, truncated."""
    if not isinstance(value, str):
        return value
    text = html.unescape(value)
    if "<" in text:
        text = html.unescape(_TAG.sub("", _BR.sub("\n", text)))
    text = _INVISIBLE.sub("", text)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    if len(text) <= limit:
        return text
    # cut on a word boundary: a value split in the middle (half an IP) would escape the redaction rules
    head = text[:limit]
    if not text[limit].isspace():
        head = head.rsplit(None, 1)[0] if len(head.split(None, 1)) > 1 else ""
    return head + f"… [обрізано, {len(text)} символів]"


def clean_obj(obj: Any, limit: int = 3000) -> Any:
    if isinstance(obj, dict):
        return {k: clean_obj(v, limit) for k, v in obj.items() if k != "links"}
    if isinstance(obj, list):
        return [clean_obj(v, limit) for v in obj]
    return clean(obj, limit)


def dump(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, indent=1, default=str)


def pick(d: dict, *keys: str) -> dict:
    return {k: d.get(k) for k in keys if k in d}
