"""
The engine: detect -> vault -> replace (anonymize) and the tolerant reverse
(deanonymize).  Sync API; the proxy calls it from a thread.

Four things make this more reliable than match/replace:

* **Consistency rescan** — every value the vault has *ever* seen this engagement
  is re-detected in new text, so an entity caught once (by regex or the LLM) is
  caught every time afterwards, even if a layer would miss it on its own.
* **Derived account names** — a person's name found once also covers the
  logins built from it (``first.last``, ``flast``, ...), see ``derive.py``.
* **Single-pass replacement** — all originals are replaced in one left-to-right
  regex scan (longest first), so substitutions can't cascade into each other.
* **Tolerant restoration** — see ``restorer.py``.
"""
from __future__ import annotations

import hashlib
import logging
import re
import threading
from collections import OrderedDict
from typing import Optional
from urllib.parse import unquote

from .config import Settings
from .derive import derived_usernames
from .detectors import LLMDetector, build_detectors
from .restorer import StreamRestorer, TolerantRestorer
from .vault import Vault

log = logging.getLogger("anonproxy.engine")

# Structured types where regex classification beats the LLM's guess.
_REGEX_WINS = frozenset({
    "TOKEN", "HASH", "CREDENTIAL", "IDENTIFIER", "MAC_ADDRESS", "IP_ADDRESS",
    "CIDR", "URL", "DOMAIN", "HOSTNAME", "EMAIL_ADDRESS", "PATH", "PAYMENT_CARD",
})

# Shapes that are provably benign but seduce contextual models: clock times
# and durations (14:23:01, 00:00:02.5). The regex floor already rejects them;
# contextual backends (gliner2 especially) still flag them, mangling real log
# timelines. Dropped before vault insertion.
_TIMELIKE = re.compile(r"^\d{1,2}:\d{2}(:\d{2})?([.]\d{1,3})?$")

# A contextual entity that is just "<label>=<value>" / "<label>: <value>" wrapping
# a precise floor entity (e.g. the model grabbed "PHPSESSID=<token>" while regex
# already captured "<token>"). Matches the leftover label/separator after removing
# the inner value — so we can drop the wrapper and keep structure (cookie names,
# "password:" prefixes) while still anonymizing the value.
_LABELISH = re.compile(r'^[\w.\-]{0,24}\s*["\']?\s*[:=]?\s*["\']?$')

# Things that must never be anonymized — they carry no client identity and the
# AI needs them to give useful, version-specific advice.
_SAFE: frozenset[str] = frozenset(w.lower() for w in {
    "nmap", "metasploit", "mimikatz", "bloodhound", "crackmapexec", "impacket",
    "hashcat", "john", "responder", "certipy", "rubeus", "secretsdump", "netexec",
    "evil-winrm", "wireshark", "burpsuite", "sqlmap", "nuclei", "ffuf", "gobuster",
    "smb", "ldap", "kerberos", "ntlm", "http", "https", "ftp", "ssh", "rdp", "dns",
    "smtp", "imap", "snmp", "nfs", "rpc", "winrm", "krbtgt",
    "apache", "nginx", "iis", "tomcat", "openssh", "openssl", "mysql", "postgres",
    "postgresql", "mariadb", "mssql", "mongodb", "redis", "samba", "exchange",
    "windows", "linux", "ubuntu", "debian", "centos", "kali", "fedora",
    "microsoft", "docker", "kubernetes", "git", "github", "gitlab", "jenkins",
    "domain users", "domain admins", "enterprise admins", "administrators",
    "localhost", "true", "false", "null", "none",
})


# A literal backslash escape (the two characters ``\n``, ``\r`` or ``\t``) as
# found in JSON nested inside a string, serialized HTTP bodies and some Burp
# exports. The letter is a word character, so a value straight after it has no
# word boundary in front: ``\n10.10.10.5`` hid the IP from every \b-anchored
# floor rule, and ``\ndc01.corp.local`` was captured as ``ndc01.corp.local``.
_ESCAPE = re.compile(r"\\[nrt]")


def _unescape_copy(text: str) -> str:
    """Same-length copy with literal ``\n`` turned into a real line break and
    ``\r`` / ``\t`` into spaces, so boundary- and line-anchored rules fire."""
    return _ESCAPE.sub(lambda m: " \n" if m.group(0)[1] == "n" else "  ", text)


def _bounded(o: str) -> str:
    pat = re.escape(o)
    if o[:1].isalnum() or o[:1] == "_":
        # ...or glued to a one-letter option: "mysql -uroot -pSecret1 -hdb01". The
        # flag letter is a word character, so without this a value the detectors
        # found there was never replaced.
        pat = r"(?:(?<!\w)|(?<=%[0-9a-fA-F]{2})|(?<=\\[nrt])|(?<=(?<![\w-])-[A-Za-z]))" + pat
    if o[-1:].isalnum() or o[-1:] == "_":
        pat = pat + r"(?!\w)"
    return pat


def replacement_pattern(originals) -> re.Pattern:
    """One alternation over ``originals``, longest first.

    Each original is guarded with word boundaries on any alphanumeric edge so a
    short term (e.g. a scope hostname "acme") is replaced as a whole token and
    never inside a larger word ("acmespeak"). A URL-encoded delimiter right
    before the value (e.g. ``%7C`` for ``|`` in a cookie) leaves a trailing
    alnum byte glued onto it — that also counts as a boundary, or a value
    sitting right after one (a hash after ``%7C``) could never be matched even
    once correctly detected.
    The same holds for a value glued to a literal backslash escape (``\\n``,
    ``\\r``, ``\\t``).
    And for a value glued to a one-letter command-line option (``-pSecret1``).

    Shared by ``Engine.anonymize`` and the eval harness, so the harness scores
    exactly the characters the proxy would replace.
    """
    return re.compile("|".join(_bounded(o) for o in sorted(originals, key=len, reverse=True)))


class Engine:
    def __init__(self, engagement: Optional[str] = None,
                 settings: Optional[Settings] = None,
                 vault: Optional[Vault] = None):
        self.settings = settings or Settings()
        if engagement:
            self.settings.engagement_id = engagement
        self.vault = vault or Vault(self.settings)
        self.detectors = build_detectors(self.settings)
        # convenience handle to the Ollama backend (if configured) for status/verify
        self.llm = next((d for d in self.detectors if d.name == "ollama"),
                        LLMDetector(self.settings))
        self.restorer = TolerantRestorer(tolerant=self.settings.restore_tolerant)
        # a floor-detector crash means that call got zero deterministic
        # coverage — track it so operators can see it during an engagement,
        # not just in a log line nobody's tailing.
        self._detector_failures: dict[str, int] = {}
        # per-original detection confidence (regex/scope=1.0, backends=model
        # score) — surfaced through export()/audit so risky redactions stand out
        self._confidence: dict[str, float] = {}
        # findings a calibrated backend (one whose confidence is a real
        # probability, e.g. "ner") reported at or above settings.contextual_trust
        self._trusted: set[str] = set()
        # Bounded LRU cache for repeated tool output / conversation history turns:
        # (sha256(text), contextual, detector_chain_sig) -> (entities, from_regex).
        # Consistency rescan still runs on every hit so newly-vaulted entities
        # are always caught even in previously-seen messages.
        self._detect_cache: OrderedDict[
            tuple[bytes, bool, tuple[int, ...]],
            tuple[dict[str, str], set[str]],
        ] = OrderedDict()
        self._cache_lock = threading.Lock()
        self._cache_max = 512

    def detector_failures(self) -> dict[str, int]:
        return dict(self._detector_failures)

    # -- detection ----------------------------------------------------------
    def _detect(self, text: str, contextual: bool) -> dict[str, str]:
        det_sig = tuple(id(d) for d in self.detectors)
        cache_key = (hashlib.sha256(text.encode()).digest(), contextual, det_sig)
        with self._cache_lock:
            cached = self._detect_cache.get(cache_key)
            if cached is not None:
                self._detect_cache.move_to_end(cache_key)
                entities = dict(cached[0])
                from_regex = set(cached[1])
            else:
                entities = {}
                from_regex = set()

        if cached is None:
            # A URL-encoded delimiter (e.g. `%7C` for `|` in a Set-Cookie value)
            # leaves an alnum byte glued directly onto the next token, defeating
            # every \b-anchored floor rule (a hash right after `%7C` never matches
            # \b[0-9a-fA-F]{64}\b, since there's no boundary between the "C" and
            # the hash). Decode once, up front, and re-run floor detectors against
            # it too — only pulling in matches whose exact text also appears
            # verbatim in the raw text, so this only rescues values unaffected by
            # decoding (hashes, tokens), not ones that change under it (passwords
            # with encoded punctuation, which the CREDENTIAL regex handles directly).
            decoded = unquote(text) if "%" in text else text
            # Same idea for literal backslash escapes (see _ESCAPE): run the
            # floor on a copy where they are real whitespace.
            unescaped = _unescape_copy(text) if "\\" in text else text
            had_failure = False

            # 1) deterministic floor (regex + scope seed) — trusted, wins for type
            for det in self.detectors:
                if not getattr(det, "floor", False):
                    continue
                try:
                    matches = det.detect(text)
                    if decoded != text:
                        matches = list(matches) + list(det.detect(decoded))
                    if unescaped != text:
                        clean = list(det.detect(unescaped, raw=text) if getattr(det, "takes_raw", False)
                                     else det.detect(unescaped))
                        # A raw match that only exists because it swallowed the
                        # escape letter ("ndc01.corp.local" from "\ndc01.corp.local")
                        # is dropped in favour of the clean one, so the host keeps
                        # the surrogate it has everywhere else. Only when EVERY
                        # occurrence sits behind exactly one backslash: a host
                        # that also appears on its own, or behind a double
                        # backslash (a UNC path, \\\\nas01.corp.local), is kept
                        # whole. What is left is a path component that is itself
                        # a hostname-shaped value starting with n/r/t and appears
                        # nowhere else — there the first letter stays in clear.
                        found = {m.text for m in clean}
                        matches = [m for m in matches
                                   if not (m.text[:1] in "nrt" and m.text[1:] in found
                                           and not re.search(r"(?:(?<!\\)|(?<=\\\\))" + re.escape(m.text), text))]
                        matches += clean
                except Exception as e:
                    log.warning("floor detector %r failed: %s", det.name, e)
                    self._detector_failures[det.name] = self._detector_failures.get(det.name, 0) + 1
                    had_failure = True
                    continue
                for m in matches:
                    if m.text not in text:
                        continue  # only found via the decoded copy; doesn't exist raw
                    entities[m.text] = m.entity_type
                    from_regex.add(m.text)
                    self._confidence[m.text] = 1.0

            # 2) contextual backends (ollama / gliner / piiranha / anonymizer-slm)
            trust = float(getattr(self.settings, "contextual_trust", 0.9))
            if contextual:
                for det in self.detectors:
                    if getattr(det, "floor", False):
                        continue
                    try:
                        if not det.available():
                            continue
                        matches = det.detect(text)
                    except Exception as e:
                        log.warning("detector %r failed: %s", det.name, e)
                        self._detector_failures[det.name] = self._detector_failures.get(det.name, 0) + 1
                        had_failure = True
                        continue
                    for m in matches:
                        if entities.get(m.text) in _REGEX_WINS:
                            continue   # regex type is more precise for structured data
                        if _TIMELIKE.match(m.text):
                            continue   # timestamp/duration, not an entity
                        entities[m.text] = m.entity_type
                        self._confidence[m.text] = float(m.confidence)
                        if getattr(det, "calibrated", False) and m.confidence >= trust:
                            self._trusted.add(m.text)

            # Never cache a degraded detection pass (e.g. a transient detector error)
            if not had_failure:
                with self._cache_lock:
                    self._detect_cache[cache_key] = (dict(entities), set(from_regex))
                    if len(self._detect_cache) > self._cache_max:
                        self._detect_cache.popitem(last=False)

        # 3) consistency rescan: anything the vault already knows, re-catch it now
        for original, etype in self.vault.known_originals():
            if original in text and original not in entities:
                entities[original] = etype
                from_regex.add(original)  # already trusted in vault; bypass min_len floor

        # 4) prefer precise floor spans over a broader wrapper a model produced
        #    ("PHPSESSID=<tok>" -> keep "<tok>", preserve the cookie name).
        for word in list(entities):
            if word in from_regex:
                continue
            for fe in from_regex:
                rest = word.replace(fe, "", 1) if len(fe) >= 6 and fe in word and fe != word else None
                # The leftover must really be a label: it has a separator, quote
                # or space in it. A workstation named after its user ("LT-jnovak",
                # "jnovak-pc" next to the account "jnovak") is a name of its own.
                # A bare space only counts around a secret ("Bearer <token>"):
                # "Acme Motors" is not a label for a host called "Motors".
                if rest is not None and _LABELISH.match(rest) and re.search(
                        r"[:=]" if entities.get(fe) not in ("TOKEN", "HASH", "CREDENTIAL") else r"[:=\s\"']", rest):
                    del entities[word]
                    self._confidence.pop(word, None)
                    break

        kept = self._filter(entities, from_regex)

        # 5) account names built from a known person's name (see derive.py):
        #    "Zuzana Taylor" caught here or earlier in the engagement also
        #    covers zuzana_taylor / ztaylor / taylorz wherever they turn up.
        if getattr(self.settings, "derive_usernames", True):
            persons = [w for w, t in kept.items() if t == "PERSON"]
            persons += [o for o, t in self.vault.known_originals() if t == "PERSON"]
            # people listed in the scope seed ("Zuzana Taylor=PERSON") count
            # from the first request, before their name has appeared anywhere
            for det in self.detectors:
                persons += [term for term, t in getattr(det, "_terms", ()) if t == "PERSON"]
            if persons:
                copy = _unescape_copy(text) if "\\" in text else text
                for account in derived_usernames(copy, persons, _SAFE):
                    if account not in kept and account in text:
                        kept[account] = "USERNAME"
                        self._confidence[account] = 1.0
        return kept

    def _filter(self, entities: dict[str, str], from_regex: set[str]) -> dict[str, str]:
        # floor for contextual findings: a lone token shorter than this is more
        # likely an ordinary word than a hostname ("db", "sql"). Regex/scope
        # matches bypass it. Configurable via ANONPROXY_CONTEXTUAL_MIN_LEN.
        min_len = max(1, int(getattr(self.settings, "contextual_min_len", 4)))
        out: dict[str, str] = {}
        for word, etype in entities.items():
            w = word.strip()
            if not w:
                continue
            lower = w.lower()
            tokens = w.split()
            # drop allowlisted / too-short single tokens (unless regex found them)
            if w not in from_regex:
                # A calibrated backend that is confident may keep a
                # three-character name ("Jan", "Eva", "FS1"); two characters
                # and below stay out whatever the score.
                trusted = word in self._trusted
                if len(tokens) == 1 and len(w) < (min(min_len, 3) if trusted else min_len):
                    continue
                if lower in _SAFE:
                    continue
                first = lower.split()[0]
                is_proper = len(tokens) >= 2 and all(
                    t[:1].isupper() for t in tokens if t
                )
                if not is_proper and first in _SAFE:
                    continue
            out[word] = etype
        return out

    def detect(self, text: str, contextual: bool = True) -> dict[str, str]:
        """Detected ``{original: entity_type}`` for ``text`` without touching the
        vault — what ``anonymize`` would replace on first sight. Used by the
        eval harness."""
        if not text or not text.strip():
            return {}
        return self._detect(text, contextual=contextual)

    # -- public: anonymize --------------------------------------------------
    def anonymize(self, text: str, is_tool_output: bool = True,
                  use_llm: Optional[bool] = None) -> str:
        if not text or not text.strip():
            return text
        contextual = is_tool_output if use_llm is None else use_llm
        entities = self._detect(text, contextual=contextual)
        if not entities:
            return text

        surrogate_map = self.vault.get_or_create_many(list(entities.items()))

        # single left-to-right pass, longest original first (see
        # ``replacement_pattern`` for the boundary rules).
        pattern = replacement_pattern(surrogate_map)
        result = pattern.sub(lambda m: surrogate_map[m.group(0)], text)
        log.info("anonymized %d entities", len(entities))
        return result

    # -- public: deanonymize ------------------------------------------------
    def deanonymize(self, text: str) -> str:
        return self.restorer.restore(text, self.vault.all_mappings())

    def stream_restorer(self, *, json_args: bool = False) -> StreamRestorer:
        # json_args=True: the fragment stream is a JSON document the client
        # assembles incrementally (tool-call partial_json/arguments) — restored
        # values containing quotes/backslashes/newlines must land string-escaped
        # or Claude Code's parse of the accumulated buffer explodes. Plain-text
        # streams keep originals verbatim.
        return StreamRestorer(self.vault.all_mappings(),
                              tolerant=self.settings.restore_tolerant,
                              escape_originals=json_args)

    # -- introspection ------------------------------------------------------
    def stats(self) -> dict:
        return self.vault.stats()

    def llm_status(self) -> dict:
        return self.llm.model_status()

    def detector_status(self) -> list[dict]:
        """Per-backend availability + detail, for /health and verify."""
        out = []
        for det in self.detectors:
            try:
                st = det.status()
            except Exception as e:
                st = {"available": False, "detail": str(e)}
            st["failures"] = self._detector_failures.get(det.name, 0)
            out.append({"name": det.name, **st})
        return out

    def contextual_available(self) -> bool:
        """True if any non-regex backend is ready to add contextual recall."""
        for det in self.detectors:
            if det.name == "regex":
                continue
            try:
                if det.available():
                    return True
            except Exception:
                continue
        return False

    def export(self) -> list[dict]:
        rows = self.vault.export()
        for r in rows:
            r["confidence"] = round(self._confidence.get(r["original"], 1.0), 2)
        return rows
