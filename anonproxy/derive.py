"""
Account names built from a person's name.

A model that catches "Zuzana Taylor" in a report can still walk past
``zuzana_taylor`` in /etc/passwd or ``ztaylor`` in a share listing - and the
account name gives the person away just as well. Once a PERSON is known (found
in this text, or already in the engagement vault), the usual ways an
organisation turns a name into a login are looked up deterministically:

    first.last  first_last  first-last  firstlast     (and last-first)
    flast       f.last      lastf       last.f
    firstl      first.l

with diacritics folded (``Ján Novák`` -> ``jnovak``, ``Müller`` -> ``mueller``
/ ``muller``), in any letter case, with trailing digits (``ztaylor2``) and with
tags joined by an underscore (``adm_ztaylor``, ``ztaylor_adm``).

Bare first or last names are deliberately not derived: too many of them are
ordinary words ("Mark", "Page", "Rose").
"""
from __future__ import annotations

import re
import unicodedata
from typing import Iterable

_LETTERS = re.compile(r"[^\W\d_]+")
_FOLD = str.maketrans({"ł": "l", "ø": "o", "đ": "d", "ß": "ss", "æ": "ae", "œ": "oe", "ı": "i"})
_UMLAUT = str.maketrans({"ä": "ae", "ö": "oe", "ü": "ue"})
_ALNUM = r"[^\W_]"                    # a letter or digit, in any script


def _fold(s: str) -> str:
    s = unicodedata.normalize("NFKD", s.translate(_FOLD))
    return "".join(c for c in s if not unicodedata.combining(c))


def _variants(part: str) -> set[str]:
    low = part.lower()
    return {low, _fold(low), _fold(low.translate(_UMLAUT))}


def name_parts(person: str) -> tuple[list[str], list[str]]:
    """``(first names, last names)`` to combine, lower-case, or two empty lists
    when ``person`` is not a first-name-plus-surname shape."""
    tokens = _LETTERS.findall(person.replace("'", "").replace("\u2019", ""))
    tokens = [t for t in tokens if len(t) >= 2]
    if not 2 <= len(tokens) <= 4:
        return [], []
    lasts = {tokens[-1], tokens[1], "".join(tokens[1:])}
    return sorted(_variants(tokens[0])), sorted(v for last in lasts for v in _variants(last))


def username_forms(person: str, safe: Iterable[str] = ()) -> set[str]:
    """Lower-case account-name shapes for one person name."""
    firsts, lasts = name_parts(person)
    safe = set(safe)
    out: set[str] = set()
    for a in firsts:
        for b in lasts:
            for x, y in ((a, b), (b, a)):
                for sep in (".", "_", "-"):
                    out.add(x + sep + y)
                if len(x) + len(y) >= 6:
                    out.add(x + y)
            for sep in (".", "_", "-"):
                if len(b) >= 3:
                    out.update((a[0] + sep + b, b + sep + a[0]))
                if len(a) >= 3 and sep != "-":
                    out.add(a + sep + b[0])
            # Glued initial forms are the ones that can collide with a word
            # ("Sam Ba" -> "samba"), so they need some length and must not be
            # on the engine's never-anonymize list.
            for glued in (a[0] + b, b + a[0], a + b[0]):
                if len(glued) >= 5:
                    out.add(glued)
    return {f for f in out if f not in safe}


def derived_usernames(text: str, persons: Iterable[str], safe: Iterable[str] = ()) -> set[str]:
    """Account names in ``text`` (exactly as written there) that are built from
    one of ``persons``. ``text`` should already have literal escapes unescaped."""
    low = text.lower()
    forms: set[str] = set()
    for person in set(persons):
        firsts, lasts = name_parts(person)
        # every form contains a whole first or last name: skip the rest cheaply
        if any(p in low for p in firsts) or any(p in low for p in lasts):
            forms |= username_forms(person, safe)
    forms = {f for f in forms if f in low}
    if not forms:
        return set()
    core = "|".join(re.escape(f) for f in sorted(forms, key=len, reverse=True))
    pat = re.compile(rf"(?<!{_ALNUM})(?:{core})\d{{0,4}}(?!{_ALNUM})", re.IGNORECASE)
    found: set[str] = set()
    for m in pat.finditer(text):
        start, end = m.span()
        while start > 0 and (text[start - 1] == "_" or text[start - 1].isalnum()):
            start -= 1                                  # adm_ztaylor
        while end < len(text) and (text[end] == "_" or text[end].isalnum()):
            end += 1                                    # ztaylor_adm
        found.add(text[start:end])
    return found
