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


def from_ai4privacy(row: dict, idx: int = 0, stats: Counter | None = None) -> dict | None:
    """Convert one ai4privacy record (``source_text`` + ``privacy_mask``).

    Returns ``None`` when the record cannot be trusted: no text, or a span whose
    offsets do not line up with its stated value. A misaligned row is dropped
    whole rather than repaired — keeping it would label a name as plain text.
    """
    text = row.get("source_text") or row.get("unmasked_text") or row.get("text")
    mask = row.get("privacy_mask")
    if isinstance(mask, str):
        try:
            mask = json.loads(mask)
        except json.JSONDecodeError:
            return None
    if not text or not isinstance(mask, list):
        return None

    spans: list[list] = []
    for m in mask:
        try:
            start, end, source = int(m["start"]), int(m["end"]), str(m["label"])
        except (KeyError, TypeError, ValueError):
            return None
        if not 0 <= start < end <= len(text):
            return None
        value = m.get("value")
        if value is not None and text[start:end] != value:
            return None
        while start < end and text[start].isspace():
            start += 1
        while end > start and text[end - 1].isspace():
            end -= 1
        ours = map_ai4privacy_label(source)
        if stats is not None:
            stats[f"{source} -> {ours or 'plain text'}"] += 1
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
        "id": f"ai4privacy-{row.get('id', idx)}", "template": "ai4privacy", "split": "train", "heldout": False,
        "language": row.get("language"), "text": text,
        "spans": [{"start": s, "end": e, "label": lab} for s, e, lab in merged], "keep": [],
    }
