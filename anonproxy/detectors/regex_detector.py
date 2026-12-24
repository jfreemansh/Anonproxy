"""
Deterministic regex detection — the precise, zero-LLM floor.

Ordering matters: more specific / longer patterns (JWTs, AWS keys, FQDNs) are
declared before more general ones (bare IPs, hostnames) so that when the engine
sorts matches longest-first the structured tokens win their span.

This layer intentionally errs toward precision.  Recall for context-dependent
entities (bare hostnames, org names, person names) is the LLM layer's job, and
the engine's consistency rescan re-catches anything either layer found *once*.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from . import Match


# Each rule: (entity_type, compiled_pattern, capture_group)
_RULES: list[tuple[str, re.Pattern, int]] = []


def _rule(entity_type: str, pattern: str, group: int = 0, flags: int = 0) -> None:
    _RULES.append((entity_type, re.compile(pattern, flags), group))


# --- High-specificity secrets / tokens (declare first) ---------------------
_rule("TOKEN", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")  # JWT
_rule("TOKEN", r"\b(?:AKIA|ASIA|AIDA|AROA|AGPA|AIPA|ANPA|ANVA|APKA)[A-Z0-9]{16}\b")    # AWS key id
_rule("TOKEN", r"\bAIza[0-9A-Za-z_-]{35}\b")                                            # Google API
_rule("TOKEN", r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")                          # GitHub PAT
_rule("TOKEN", r"\bgithub_pat_[A-Za-z0-9_]{22,}\b")                                     # GitHub fine-grained PAT
_rule("TOKEN", r"\bglpat-[A-Za-z0-9_-]{20}\b")                                          # GitLab PAT
_rule("TOKEN", r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")                                        # Anthropic API
_rule("TOKEN", r"\bsk-proj-[A-Za-z0-9_-]{20,}\b")                                       # OpenAI API
_rule("TOKEN", r"\bhf_[A-Za-z0-9]{20,}\b")                                              # HuggingFace
_rule("TOKEN", r"\b(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{10,}\b")                       # Stripe
_rule("TOKEN", r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")                                      # Slack
# Full PEM private key block first, with header-only fallback for truncated dumps
_rule("TOKEN", r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]+?-----END [A-Z ]*PRIVATE KEY-----")
_rule("TOKEN", r"-----BEGIN [A-Z ]*PRIVATE KEY-----")                                    # PEM marker

# --- Web app: auth headers & session cookies (high specificity, declare early) ---
_rule("TOKEN", r"(?i)\bauthorization\s*:\s*bearer\s+([A-Za-z0-9._~+/=-]{8,})", group=1)
_rule("CREDENTIAL", r"(?i)\bauthorization\s*:\s*basic\s+([A-Za-z0-9+/=]{8,})", group=1)
# Common session / CSRF / OAuth cookie + param names -> capture the value
# The separator may not cross a line break and the value needs an alphanumeric:
# "User Name   SID\n======== ====" (whoami /all) used to yield the underline as
# a session token.
_rule("TOKEN",
      r"(?i)\b(?:PHPSESSID|JSESSIONID|ASP\.NET_SessionId|connect\.sid|laravel_session|"
      r"sessionid|csrftoken|csrf_token|xsrf[-_]token|x-csrf-token|"
      r"access_token|refresh_token|id_token|auth_token|remember_token)"
      r"[ \t]*[=:][ \t]*\"?(?=[A-Za-z0-9._~+/=-]*[A-Za-z0-9])([A-Za-z0-9._~+/=-]{6,})\"?", group=1)
# "session", "sid" and "bearer" are also ordinary column / field names
# (mimikatz prints "Session : RemoteInteractive from 2"), so their value has to
# look like a token: it contains a digit, or it is at least 24 characters long.
_rule("TOKEN",
      r"(?i)\b(?:session|sid|bearer)"
      r"[ \t]*[=:][ \t]*\"?(?=[A-Za-z0-9._~+/=-]*\d|[A-Za-z0-9._~+/=-]{24,})([A-Za-z0-9._~+/=-]{6,})\"?",
      group=1)
# Every app/CMS invents its own session cookie names (WordPress's
# wordpress_logged_in_<hash>, wordpress_sec_<hash>, etc. aren't on any fixed
# list above and never will be) — so also redact by STRUCTURE: any cookie
# value in a Set-Cookie response header or a Cookie request header, whatever
# it's named. Over-redacting a boring cookie is free; missing a live session
# token is not.
# Value classes exclude backslash and quotes: bodies arrive JSON-serialized,
# where \r\n are literal backslash sequences — without the backslash bound a
# cookie value swallows subsequent headers (and whole JSON records) as one
# giant token. Real cookie values never contain raw backslashes.
_rule("TOKEN", r"(?im)^set-cookie:\s*[\w.-]+=([^;\r\n\\']{4,})", group=1)
# Further pairs are only followed across a ";" that hugs the previous value, as
# cookies are written ("a=1; b=2"). sudo's log line "PWD=/home/x ; USER=root ;
# COMMAND=/usr/bin/vim /etc/shadow" has a space before each ";" and is left alone.
_rule("TOKEN",
      r"(?im)(?:^cookie:\s*|(?<=\S);\s*)"
      r"(?!(?:path|domain|secure|httponly|samesite|expires|max-age|priority)\s*=)"
      r"[\w.-]+=([^;\r\n\\']{4,})", group=1)

# --- Hashes ----------------------------------------------------------------
# LM:NT combined (pwdump / secretsdump format) — match before bare md5/sha
_rule("HASH", r"\b[0-9a-fA-F]{32}:[0-9a-fA-F]{32}\b")
_rule("HASH", r"\b[0-9a-fA-F]{64}\b")   # sha256
_rule("HASH", r"\b[0-9a-fA-F]{40}\b")   # sha1
_rule("HASH", r"\$(?:1|2[aby]|5|6|y)\$[./A-Za-z0-9$]{8,}")  # crypt / bcrypt
_rule("HASH", r"\b[0-9a-fA-F]{32}\b")   # md5 / NTLM (declared after the longer ones)

# --- Personal identifiers (common in web app request/response bodies) -------
_rule("IDENTIFIER", r"\b\d{3}-\d{2}-\d{4}\b")   # US SSN

# --- Network ---------------------------------------------------------------
_rule("MAC_ADDRESS", r"\b(?:[0-9a-fA-F]{2}[:-]){5}[0-9a-fA-F]{2}\b")
# CIDR before bare IP
_rule("CIDR", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)/\d{1,2}\b")
_rule("IP_ADDRESS", r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
# IPv6 (full and ::-compressed forms; filtered by _ipv6_plausible)
_rule(
    "IP_ADDRESS",
    r"(?<![0-9a-fA-F:])(?:[0-9a-fA-F]{1,4}:){1,6}:"
    r"(?:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*)?(?![0-9a-fA-F:])",
)
_rule("IP_ADDRESS", r"\b(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F]{0,4}\b")


def _ipv6_plausible(value: str) -> bool:
    """Reject hex-colon runs that are not addresses.

    The loose IPv6 pattern matches ANY run of hex groups joined by colons:
    ``HH:MM:SS`` timestamps, the ``1000:1000:`` uid:gid pair of /etc/passwd,
    the ``2026:21:30:18`` tail of an access-log date. Mangling those into
    addresses corrupts real data. Accepted: anything using ``::`` compression,
    or at least six non-empty groups of which one is a full four-digit hextet
    (eight is the proper form; shortened ones turn up in tool output).
    """
    if "::" in value:
        return True
    groups = value.split(":")
    return len(groups) >= 6 and all(groups) and any(len(g) == 4 for g in groups)


# Well-known AD groups and built-in accounts. They carry no client identity and
# the model upstream needs them verbatim to reason about privileges.
_WELLKNOWN = (
    r"(?:Domain (?:Users|Admins|Computers|Controllers|Guests)|Enterprise Admins|Schema Admins|"
    r"Administrators?|Remote Desktop Users|Backup Operators|Account Operators|Authenticated Users|"
    r"Everyone|Users|Guests?|krbtgt)"
)
# BloodHound-style principals: "DOMAIN ADMINS@CORP.LOCAL". Only the realm is
# sensitive; without this the e-mail rule takes "ADMINS@CORP.LOCAL" and the
# group name is lost. Declared before the e-mail rule so it claims the span.
_rule("DOMAIN", r"(?i)(?<![\w.%+-])" + _WELLKNOWN + r"@((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})\b", group=1)

# --- URLs / domains / email ------------------------------------------------
_rule("URL", r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s\"'`<>\]]+")
_rule("EMAIL_ADDRESS", r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# FQDN incl. internal TLDs (.local/.corp/.lan/.internal) and public TLDs
_TLDS = (
    # internal / lab suffixes
    "local|corp|lan|internal|intra|intranet|home|test|example|localdomain|"
    # generic TLDs common on engagements
    "com|net|org|io|ai|app|dev|cloud|tech|xyz|online|site|store|info|biz|co|"
    "gov|edu|mil|int|me|tv|gg|sh|so|to|cc|id|"
    # country TLDs
    "uk|de|fr|es|pt|nl|br|eu|cz|sk|us|ca|au|nz|jp|cn|ru|in|ch|at|be|se|no|dk|"
    "fi|it|pl|ie|gr|hu|ro|ua|kr|sg|hk|za|mx|ar|cl|tr|il|ae|sa"
)
_LABEL = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
_rule("DOMAIN", r"\b(?:" + _LABEL + r"\.)+(?:" + _TLDS + r")\b")
# Upper-case FQDNs: BloodHound, Kerberos realms and NetBIOS-style output print
# DC01.CORP.LOCAL / CORP.LOCAL. The suffix list is deliberately NOT made
# case-insensitive as a whole — that would turn every CamelCase member access
# (System.IO, System.Net, User.Id) into a "domain" and shred stack traces.
# Instead the suffix AND the label before it must both be upper-case, which
# code identifiers essentially never are; labels further left may be any case.
_rule("DOMAIN",
      r"\b(?:" + _LABEL + r"\.)*[A-Z0-9](?:[A-Z0-9-]{0,61}[A-Z0-9])?\.(?:" + _TLDS.upper() + r")\b")

# --- Windows domain accounts ----------------------------------------------
# The backslash must not open an escape sequence: bodies arrive JSON-
# serialized, so \n / \r / \" are line breaks and quotes, not CORP\user.
_rule("HOSTNAME", r"(?i)\b([A-Za-z0-9.-]{2,30})\\(?=" + _WELLKNOWN + r"\b)", group=1)   # CORP\Domain Users -> CORP
_rule("USERNAME",
      r"\b[A-Za-z0-9.-]{2,30}\\(?![nrt\"'\\])(?!(?i:" + _WELLKNOWN + r")\b)[A-Za-z0-9._-]{2,30}\b")   # CORP\jsmith

# Labeled usernames: "username":"nickkilla", log=nickkilla&, user=jsmith —
# the label is right there, no model needed. Two branches, tuned against
# field false positives from real burp exports:
#   * `=` (query/form params) stays loose — URL params are unambiguous.
#   * `:` requires a QUOTED JSON key. Unquoted `key:"value"` colon pairs are
#     JS object literals / i18n tables (User:"Failed", log:"Hit") and flooded
#     the vault with UI-label words as "usernames". Booleans/numbers excluded.
_rule("USERNAME",
      r"(?i)\b(?:username|user[_-]?name|screen[_-]?name|login|logname|log|user)"
      r"\"?\]?\s*=\s*(?!(?:true|false|null|none|\"|'))"
      r"([A-Za-z][A-Za-z0-9._@-]{2,31})", group=1)
_rule("USERNAME",
      r"\"(?:username|user[_-]?name|screen[_-]?name|login)\"\s*:\s*\""
      r"([A-Za-z][A-Za-z0-9._@-]{1,31})\"", group=1)

# --- Credentials in labeled contexts (password=..., pass: ...) -------------
# The value stops at whitespace OR `&` — without the `&` bound, a value inside
# a form-urlencoded body (no whitespace anywhere) swallows every remaining
# field on the line as one "credential", which then collides with whatever
# else matched further down and gets silently dropped as "overlapping".
# A second colon is a scope operator, not a separator: mimikatz "token::elevate",
# C++ / Rust "secret::Key". ":=" assignment is accepted as a separator.
# The label and its value must share a line: after an interactive prompt
# ("user@host's password: <newline>") the next line is output, not a secret.
# JSON-quoted credentials ("password": "secret", "api_key": "...")
_rule("CREDENTIAL",
      r'(?i)"(?:password|passwd|pwd|pass|secret|api[_-]?key|token)"\s*:\s*"([^"\\\r\n]{6,})"',
      group=1)
_rule("CREDENTIAL",
      r"(?i)(?<!no)(?:password|passwd|pwd|pass|secret|api[_-]?key|token)[ \t]*(?::=|[:=])[ \t]*(?!:)"
      r"([^\s&\\']{6,})", group=1)

# Payment card numbers: 13–19 digits, optionally space/dash grouped. Validated
# with the Luhn checksum to keep false positives near zero (so we don't anonymize
# random long digit strings like order ids or timestamps).
# A candidate must not start or end inside an alphanumeric run: a run of 13+
# digits in the middle of a hex hash (…1383680980462c1a) is not a card, and
# because cards claim their span first, a Luhn-valid one there used to block
# the HASH rule as "overlapping" and leak the rest of the hash.
_CC_CANDIDATE = re.compile(r"(?<![A-Za-z0-9.])(?:\d[ -]?){13,19}(?<![ -])(?![A-Za-z0-9])")


# Luhn alone passes one random digit run in ten: the 18-digit lastLogon
# FILETIME of an LDAP dump, or pieces of a SID ("1-5-21-8722334415"). A card is
# written as one run or in 4-digit groups (4-6-5 for Amex) and starts with an
# issuer digit 2-6.
_CC_SHAPE = re.compile(r"^[2-6](?:\d{12,18}|\d{3}([ -])\d{4}\1\d{4}\1\d{1,7}|\d{3}([ -])\d{6}\2\d{5})$")


def _luhn_ok(digits: str) -> bool:
    if not 13 <= len(digits) <= 19:
        return False
    total, parity = 0, len(digits) % 2
    for i, ch in enumerate(digits):
        d = ord(ch) - 48
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


# Tool names / protocols / very common words never to flag as ORG/HOST etc.
SAFE_WORDS: frozenset[str] = frozenset(w.lower() for w in {
    "localhost", "example", "pentest", "8.8.8.8", "1.1.1.1", "127.0.0.1",
    "0.0.0.0", "255.255.255.255", "169.254.169.254", "::1",
    "github.com", "gitlab.com", "anthropic.com", "openai.com",
    "claude.ai", "claude-code",
    # placeholders and built-ins that only look like DOMAIN\\user
    "domain\\uid", "domain\\user", "domain\\username", "authority\\system", "authority\\network",
    "authority\\local", "builtin", "workgroup",
})

# Reference and standards sites: a URL there cannot identify a client, and they
# saturate tool banners, XML namespaces and finding write-ups.
_PUBLIC_HOSTS: frozenset[str] = frozenset({
    "nmap.org", "nvd.nist.gov", "cve.mitre.org", "www.cve.org", "attack.mitre.org", "cwe.mitre.org",
    "owasp.org", "www.owasp.org", "www.w3.org", "schemas.xmlsoap.org", "schemas.microsoft.com",
    "www.exploit-db.com", "exploit-db.com", "portswigger.net", "hashcat.net", "www.openwall.com",
    "www.kali.org", "www.first.org",
})
# Accounts every system has. As a user name they identify nobody; as a password
# ("password=root") they are still a credential, so this applies to USERNAME only.
_BUILTIN_ACCOUNTS: frozenset[str] = frozenset({
    "root", "administrator", "guest", "anonymous", "nobody", "system", "www-data", "krbtgt", "daemon",
})
_URL_HOST = re.compile(r"://([^/:?#\s]+)")
# Values that stand in for a missing or masked secret.
_PLACEHOLDER = re.compile(r"(?i)^(?:[*x•.\-]{4,}|\(null\)|<[a-z ]+>|\[[a-z ]+\]|redacted|none|n/a|null)$")


def _benign(entity_type: str, value: str) -> bool:
    if entity_type == "URL":
        m = _URL_HOST.search(value)
        return bool(m) and m.group(1).lower() in _PUBLIC_HOSTS
    if entity_type == "DOMAIN":
        return value.lower() in _PUBLIC_HOSTS
    if entity_type == "CREDENTIAL":
        return bool(_PLACEHOLDER.match(value))
    if entity_type == "USERNAME":
        return value.lower() in _BUILTIN_ACCOUNTS
    return False


def detect(text: str) -> list["Match"]:
    from . import Match  # local import avoids circular import at module load

    spans: list[tuple[int, int, str, str]] = []  # (start, end, text, type)
    occupied: list[tuple[int, int]] = []

    def overlaps(a: int, b: int) -> bool:
        return any(not (b <= s or a >= e) for s, e in occupied)

    # Payment cards first (Luhn-checked) so they claim their span before the
    # generic numeric rules.
    for m in _CC_CANDIDATE.finditer(text):
        value = m.group()
        digits = value.replace(" ", "").replace("-", "")
        if _luhn_ok(digits) and _CC_SHAPE.match(value):
            occupied.append((m.start(), m.start() + len(value)))
            spans.append((m.start(), m.start() + len(value), value, "PAYMENT_CARD"))

    for entity_type, pattern, group in _RULES:
        for m in pattern.finditer(text):
            start, end = m.span(group)
            if start < 0:
                continue
            value = m.group(group)
            if not value or value.lower() in SAFE_WORDS or _benign(entity_type, value):
                continue
            # "/opt/tools/sync.sh", "lib\\libssl.so": a path component, not a
            # host under the .sh / .so TLD. (URLs are claimed by the URL rule first.)
            if entity_type == "DOMAIN" and value[-3:].lower() in (".sh", ".so") \
                    and text[start - 1:start] in ("/", "\\"):
                continue
            if entity_type == "IP_ADDRESS" and ":" in value \
                    and not _ipv6_plausible(value):
                continue
            if overlaps(start, end):
                continue
            occupied.append((start, end))
            spans.append((start, end, value, entity_type))

    # de-dup identical strings, keep first type seen
    seen: dict[str, str] = {}
    for _, _, value, etype in spans:
        seen.setdefault(value, etype)
    return [Match(text=v, entity_type=t, source="regex") for v, t in seen.items()]
