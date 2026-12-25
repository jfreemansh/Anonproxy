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
# --- AD certificate authorities ----------------------------------------------
# AD CS names a CA "<NetBIOS domain>-<server>-CA" by default (CORP-DC01-CA), so
# the name carries both the client's domain and a server name. Everything before
# the "-CA" is taken as one value. First where the context says it is a CA name
# (certipy / certutil output, a certificate subject or issuer, the -ca argument),
# then bare, where it needs at least two parts and an upper-case "-CA".
_CA_PREFIX = r"([A-Za-z0-9][A-Za-z0-9-]{1,62}?)-CA\b"
_rule("HOSTNAME", r"(?i)\bCA Name\s*:\s*" + _CA_PREFIX, group=1)
_rule("HOSTNAME", r"(?i)\bCN\s*=\s*" + _CA_PREFIX, group=1)
_rule("HOSTNAME", r"(?<![\w-])-ca\s+" + _CA_PREFIX, group=1)
_rule("HOSTNAME", r"\b([A-Za-z0-9]+(?:-[A-Za-z0-9]+)+)-CA\b", group=1)
# Words that make up a CA's role, not a client's name: "Issuing-Root-CA".
_CA_GENERIC: frozenset[str] = frozenset({
    "root", "sub", "subordinate", "issuing", "enterprise", "standalone", "policy", "intermediate", "global",
    "public", "private", "test", "dev", "online", "offline", "internal", "external", "demo", "example", "lab",
    "my", "the", "ca",
})

# --- Windows names: profiles, UNC hosts, DOMAIN\account ---------------------
# A profile folder is the account name: C:\Users\jnovak\Desktop, also with the
# doubled backslashes of JSON (C:\\Users\\jnovak) or C:/Users/jnovak. Only with
# a backslash or a drive letter in front - "/users/profile" is a web route.
_PROFILE_NAME = (r"(?!(?:Public|Default(?: User)?|All Users|defaultuser\d*|DefaultAppPool|admin|user|test|temp)"
                 r"(?![\w.-]))([A-Za-z0-9_][A-Za-z0-9._-]{0,30}[A-Za-z0-9_$])(?![\w-])")
_rule("USERNAME", r"(?i)\\(?:Users|Documents and Settings)\\{1,2}" + _PROFILE_NAME, group=1)
_rule("USERNAME", r"(?i)\b[A-Z]:/Users/" + _PROFILE_NAME, group=1)
# \\FS01\share (or \\\\FS01\\share in JSON): the server is the sensitive part,
# the share name stays. Dotted hosts and addresses belong to the DOMAIN / IP rules.
_rule("HOSTNAME", r"(?<![\\\w])(?:\\\\\\\\|\\\\)(?=[0-9-]*[A-Za-z])([A-Za-z0-9][A-Za-z0-9-]{1,14})(?=\\{1,2}[\w$.-])",
      group=1)
# DOMAIN\account. The left side must start a token of its own: in C:\Users\x,
# \\FS01\share and HKLM\SAM\Domains the backslash separates path components,
# not a domain from an account. Neither side may run on into a longer path.
_DOM = r"(?<![\\/\w.-])([A-Za-z0-9][A-Za-z0-9.-]{1,29})\\"
_rule("HOSTNAME", r"(?i)" + _DOM + r"(?=" + _WELLKNOWN + r"\b)", group=1)                 # CORP\Domain Users -> CORP
# CORP\jsmith is two names: the domain and the account each get their own
# surrogate (see _domain_account), so "jsmith" is the same account to the model
# upstream whether or not the domain is written in front of it.
_PAIR = "DOMAIN\\ACCOUNT"
_rule(_PAIR, _DOM + r"(?![nrt\"'\\])(?!(?i:" + _WELLKNOWN + r")\b)(?![\w.$-]*\\)([A-Za-z0-9._-]{2,30})\b")
# The same pair as JSON writes it, "CORP\\jsmith". With the backslash doubled,
# a following n / r / t cannot be an escape, so those names are allowed here.
_rule("HOSTNAME", r"(?i)" + _DOM + r"\\(?=" + _WELLKNOWN + r"\b)", group=1)
_rule(_PAIR, _DOM + r"\\(?![\"'\\])(?!(?i:" + _WELLKNOWN + r")\b)(?![\w.$-]*\\)([A-Za-z0-9._-]{2,30})\b")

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
# Left of a backslash, these are a folder, a registry hive or a built-in
# authority - never a client's domain.
_NOT_A_DOMAIN: frozenset[str] = frozenset({
    "hklm", "hkcu", "hkcr", "hku", "hkcc", "hkey_local_machine", "hkey_current_user", "hkey_classes_root",
    "hkey_users", "hkey_current_config", "system", "software", "sam", "security", "microsoft", "windows",
    "system32", "syswow64", "program", "files", "programdata", "appdata", "local", "roaming", "temp", "tmp",
    "users", "desktop", "documents", "downloads", "inetpub", "wwwroot", "sysvol", "netlogon", "policies",
    "scripts", "tools", "bin", "lib", "src", "authority", "builtin", "service", "apppool", "workgroup",
    "currentcontrolset", "currentversion", "services", "classes", "wow6432node",
})
_FILE_EXT = re.compile(
    r"(?i)\.(?:exe|dll|sys|ps1|psm1|bat|cmd|vbs|js|py|sh|txt|log|ini|inf|xml|json|ya?ml|conf|config|cfg|csv|dat|db|"
    r"sql|bak|tmp|zip|7z|rar|tar|gz|pdf|docx?|xlsx?|pptx?|msi|lnk|pem|pfx|p12|cer|crt|key|kdbx|dit|hiv|sav|evtx|"
    r"dmp|html?|aspx?|php|jar|war|png|jpe?g|gif)$")
_URL_HOST = re.compile(r"://([^/:?#\s]+)")
# Values that stand in for a missing or masked secret.
_PLACEHOLDER = re.compile(r"(?i)^(?:[*x•.\-]{4,}|\(null\)|<[a-z ]+>|\[[a-z ]+\]|redacted|none|n/a|null)$")


# Account names that are a role, a product or an everyday word. On their own
# they would be replaced wherever the word occurs for the rest of the
# engagement ("backup", "scanner"), so CORP\backup stays one value.
_GENERIC_ACCOUNTS: frozenset[str] = frozenset({
    "admin", "adm", "backup", "backups", "service", "services", "svc", "scanner", "scan", "test", "tester", "testing",
    "user", "users", "support", "helpdesk", "operator", "sql", "sqlservice", "web", "www", "ftp", "mail", "smtp",
    "print", "printer", "deploy", "build", "jenkins", "ansible", "monitor", "monitoring", "nagios", "zabbix",
    "veeam", "sync", "share", "public", "temp", "default", "install", "setup", "kiosk", "reception", "info",
    "office", "sales", "finance", "dev", "developer", "prod", "stage", "staging", "demo", "master", "security",
    "audit", "oracle", "postgres", "mysql", "mssql", "apache", "nginx", "tomcat", "exchange", "sharepoint",
    "john", "git", "docker", "vagrant", "ubuntu", "kali", "student", "training", "guest", "owner", "manager",
    "local", "remote", "report", "reports", "api", "app", "application", "database", "server", "client",
})
_FQDN = re.compile(r"(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}")


def _domain_account(m: "re.Match", raw: str | None = None) -> list[tuple[int, int, str, str]]:
    """Spans for one DOMAIN\\account match: the two names separately, the pair
    as one value where splitting would do harm, or nothing for a path."""
    whole, left, right = m.group(0), m.group(1), m.group(2)
    if raw is not None and raw[max(0, m.start() - 2):m.start()] in ("\\n", "\\r", "\\t"):
        # Seen only because the engine blanked a literal \n / \r / \t in front.
        # In C:\Users\rnovak\Desktop that "escape" is a path separator and
        # "novak\Desktop" is no account. Text that really writes a line break
        # as \n also doubles its backslashes, so only the doubled form counts,
        # and not when the escape itself follows a backslash (C:\\Users\\rnovak).
        doubled = "\\\\" in whole
        if not doubled or raw[max(0, m.start() - 3):m.start() - 2] == "\\":
            return []
    if raw is not None and raw[m.end():m.end() + 1] == "\\":
        return []        # ...\Motors\Icarus\notes.txt: the path runs on, the copy only hid the "\n" of "\notes"
    low_l, low_r = left.lower(), right.lower()
    if whole.lower().replace("\\\\", "\\") in SAFE_WORDS or _benign("USERNAME", whole) or _benign("HOSTNAME", left):
        return []                                   # placeholder, built-in authority, path or file
    domain = (m.start(1), m.end(1), left, "DOMAIN" if _FQDN.fullmatch(left) else "HOSTNAME")
    if low_r in _BUILTIN_ACCOUNTS:
        return [domain]                             # CORP\root: the domain is the client's, the account is everyone's
    if len(left) < 3 or len(right) < 4 or low_r in _GENERIC_ACCOUNTS or low_r in SAFE_WORDS or low_l in SAFE_WORDS:
        # "AD" or "backup" as a word of its own is too common to replace
        # everywhere, and leaving it in clear would leak it: keep the pair whole.
        return [(m.start(), m.end(), whole, "USERNAME")]
    return [domain, (m.start(2), m.end(2), right, "USERNAME")]


def _benign(entity_type: str, value: str) -> bool:
    if entity_type == "URL":
        m = _URL_HOST.search(value)
        return bool(m) and m.group(1).lower() in _PUBLIC_HOSTS
    if entity_type == "DOMAIN":
        return value.lower() in _PUBLIC_HOSTS
    if entity_type == "CREDENTIAL":
        return bool(_PLACEHOLDER.match(value))
    if entity_type == "USERNAME":
        if "\\" in value:                       # DOMAIN\account
            left, right = value.lower().split("\\", 1)
            if left in _NOT_A_DOMAIN or _FILE_EXT.search(right):
                return True                     # Files\Common, scripts\run.ps1, HKLM\SAM
        return value.lower() in _BUILTIN_ACCOUNTS
    if entity_type == "HOSTNAME":
        return value.lower() in _NOT_A_DOMAIN or all(part in _CA_GENERIC for part in value.lower().split("-"))
    return False


def detect(text: str, raw: str | None = None) -> list["Match"]:
    """``raw`` is the original when ``text`` is the engine's same-length copy
    with literal escapes blanked; rules that split a match into bare names use
    it to tell a real token start from a path separator."""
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
            if entity_type == _PAIR:
                # Each name on its own merits: when an earlier rule already has
                # the domain ("corp.local\\mkovac"), the account is still taken.
                for part in _domain_account(m, raw):
                    if not overlaps(part[0], part[1]):
                        occupied.append(part[:2])
                        spans.append(part)
                continue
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
