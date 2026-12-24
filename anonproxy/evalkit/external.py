"""
Adapters from public PII corpora to the evalkit JSONL format, for mixing some
natural-language text into training next to the synthetic pentest corpus.

Only the labels that map onto ours are kept; every other label in the source
becomes plain text. That is the catch with any external corpus: whatever it
does NOT annotate is taught as "not sensitive". A corpus without a company
label will push ORGANIZATION recall down — always compare a run with and
without the extra data in the harness before keeping it.

Check the licence of whatever you load. Several of these corpora are
non-commercial or custom-licensed.
"""
from __future__ import annotations

import ast
import json
import re
from collections import Counter

# ai4privacy label -> ours. The label sets differ between releases
# (GIVENNAME1 / LASTNAME2 in pii-masking-300k, GIVENNAME / SURNAME in the
# "open" sets, FIRSTNAME / COMPANYNAME in 200k), hence patterns.
_AI4PRIVACY = [
    (re.compile(r"^(GIVENNAME|FIRSTNAME|MIDDLENAME|LASTNAME|SURNAME|NAME)\d*$"), "PERSON"),
    (re.compile(r"^USERNAME$"), "USERNAME"),
    (re.compile(r"^(PASS|PASSWORD)$"), "CREDENTIAL"),
    (re.compile(r"^(COMPANY|COMPANYNAME|ORGANI[SZ]ATION)$"), "ORGANIZATION"),
    (re.compile(r"^EMAIL$"), "EMAIL_ADDRESS"),
    (re.compile(r"^(IP|IPV4|IPV6)$"), "IP_ADDRESS"),
    (re.compile(r"^(MAC|MACADDRESS)$"), "MAC_ADDRESS"),
]


def map_ai4privacy_label(label: str) -> str | None:
    key = re.sub(r"[^A-Z0-9]", "", str(label).upper())
    for pattern, ours in _AI4PRIVACY:
        if pattern.match(key):
            return ours
    return None


# NVIDIA Nemotron-PII (CC BY 4.0): English documents, structured and unstructured,
# with first/last names, user names, passwords AND company names annotated — so
# unlike the ai4privacy "open" sets it does not teach company names as plain text.
_NEMOTRON = {
    "first_name": "PERSON", "last_name": "PERSON", "name": "PERSON",
    "user_name": "USERNAME",
    "password": "CREDENTIAL", "api_key": "CREDENTIAL",
    "company_name": "ORGANIZATION", "company": "ORGANIZATION",
    "email": "EMAIL_ADDRESS", "ipv4": "IP_ADDRESS", "ipv6": "IP_ADDRESS", "mac_address": "MAC_ADDRESS",
}


def map_nemotron_label(label: str) -> str | None:
    return _NEMOTRON.get(str(label).strip().lower())


def _build(text, items, mapper, source: str, row: dict, idx: int, stats: Counter | None) -> dict | None:
    """Shared conversion. ``items`` are (start, end, label, value-or-None).

    Returns ``None`` when the record cannot be trusted: no text, or a span whose
    offsets do not line up with its stated value. A misaligned row is dropped
    whole rather than repaired — keeping it would label a name as plain text.
    """
    if not text or items is None:
        return None
    spans: list[list] = []
    for start, end, label, value in items:
        if not 0 <= start < end <= len(text):
            return None
        if value is not None and text[start:end] != value:
            return None
        while start < end and text[start].isspace():
            start += 1
        while end > start and text[end - 1].isspace():
            end -= 1
        ours = mapper(label)
        if stats is not None:
            stats[f"{label} -> {ours or 'plain text'}"] += 1
        if ours and end > start:
            spans.append([start, end, ours])

    spans.sort()
    merged: list[list] = []
    for start, end, label in spans:
        if merged and start < merged[-1][1]:
            continue                                   # overlapping annotation: keep the first
        if merged and label == "PERSON" == merged[-1][2] and not text[merged[-1][1]:start].strip() \
                and start - merged[-1][1] <= 2:
            merged[-1][1] = end                        # given name + surname -> one PERSON
        else:
            merged.append([start, end, label])
    return {
        "id": f"{source}-{row.get('id', row.get('uid', idx))}", "template": source, "split": "train",
        "heldout": False, "language": row.get("language") or row.get("locale"), "text": text,
        "spans": [{"start": s, "end": e, "label": lab} for s, e, lab in merged], "keep": [],
    }


def _items(raw, value_key: str):
    """Normalise a span list that may arrive as a JSON string or a Python-literal string."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            try:
                raw = ast.literal_eval(raw)
            except (ValueError, SyntaxError):
                return None
    if not isinstance(raw, list):
        return None
    out = []
    for m in raw:
        try:
            out.append((int(m["start"]), int(m["end"]), str(m["label"]), m.get(value_key)))
        except (KeyError, TypeError, ValueError, AttributeError):
            return None
    return out


def from_ai4privacy(row: dict, idx: int = 0, stats: Counter | None = None) -> dict | None:
    """Convert one ai4privacy record (``source_text`` + ``privacy_mask``)."""
    text = row.get("source_text") or row.get("unmasked_text") or row.get("text")
    return _build(text, _items(row.get("privacy_mask"), "value"), map_ai4privacy_label, "ai4privacy", row, idx, stats)


def from_nemotron(row: dict, idx: int = 0, stats: Counter | None = None) -> dict | None:
    """Convert one NVIDIA Nemotron-PII record (``text`` + ``spans``)."""
    return _build(row.get("text"), _items(row.get("spans"), "text"), map_nemotron_label, "nemotron", row, idx, stats)


def convert(row: dict, idx: int = 0, stats: Counter | None = None) -> dict | None:
    """Pick the adapter from the record's own fields."""
    if "privacy_mask" in row:
        return from_ai4privacy(row, idx, stats)
    if "spans" in row and "text" in row:
        return from_nemotron(row, idx, stats)
    return None
