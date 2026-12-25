"""
Real-data test that never leaves this machine.

Feeds your own captures (Burp exports, HAR files, tool output, notes, reports)
through the real anonymization engine, sends only the anonymized text to a
model served by a local Ollama, restores the answer, and looks for leaks:

    python -m anonproxy.evalkit.realworld ~/engagements/acme/ burp-export.xml \\
        --upstream-model llama3.1:8b --must-not-leak acme-terms.txt

What it checks, with no hand labelling:

* **must-not-leak terms** - a list you write (client name, domains, hosts,
  people). Any occurrence left in the anonymized text is a leak. The list is
  only used to check, not to help detection, unless you pass --use-scope.
* **variant leaks** - a value the engine replaced somewhere that still occurs
  in another letter case ("DC01" replaced, "dc01" left behind).
* **component leaks** - a piece of a replaced domain, URL or e-mail address
  that still occurs on its own ("acme" after acme.local was replaced).
* **audit** - a second detector chain reads the anonymized text; whatever it
  flags that is not one of our surrogates is listed for you to review.
* **round trip** - restoring the anonymized text gives the original back, and
  the model's answer comes back with no surrogate left in it.

Locality is enforced, not assumed: the Ollama endpoint (and the optional HTTP
proxy) must resolve to a loopback address or the run refuses to start, and
detection uses an in-memory vault that is gone when the process exits.

Two kinds of output are written under --out (default ~/.anonproxy/realtest/):

    summary.txt / summary.json   counts and entity types only - safe to share
    details/                     real values - keep on this machine, and do not
                                 paste them into a hosted assistant
"""
from __future__ import annotations

import argparse
import base64
import datetime
import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

from . import harness

DEFAULT_TASK = ("Summarise what this shows. Then list every host, account and credential it mentions, "
                "with what you learned about each.")
SYSTEM = "You are assisting a penetration tester with their own authorised engagement data. Be concise and exact."
# Pieces of a domain / URL / address that say nothing about the client on their own.
_COMMON = frozenset("""www mail smtp imap login admin portal api app apps intra intranet local corp internal lan
home test dev prod stage staging http https com net org info example cloud office files static assets cdn auth sso
vpn remote owa webmail server servers index html php aspx json users user account accounts support""".split())


# ---------------------------------------------------------------------------
# locality
# ---------------------------------------------------------------------------
def require_loopback(url: str, what: str) -> str:
    """Return ``url`` normalised, or exit if it does not point at this machine."""
    full = url if "://" in url else "http://" + url
    host = urlparse(full).hostname or ""
    try:
        addrs = {info[4][0] for info in socket.getaddrinfo(host, None)}
    except OSError as e:
        raise SystemExit(f"{what}: cannot resolve {host!r} ({e})") from e
    remote = sorted(a for a in addrs if not ipaddress.ip_address(a.split("%")[0]).is_loopback)
    if remote or not addrs:
        raise SystemExit(f"{what} {url!r} is not on this machine (resolves to {', '.join(remote) or 'nothing'}). "
                         "Refusing to run: this test only ever talks to loopback addresses.")
    return full.rstrip("/")


# ---------------------------------------------------------------------------
# loading captures
# ---------------------------------------------------------------------------
def _decode(raw: bytes) -> str | None:
    if b"\x00" in raw[:8192]:
        return None
    return raw.decode("utf-8", errors="replace")


def _http_text(raw: bytes) -> str:
    """An HTTP message as text; a binary body is dropped, the headers are kept."""
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, sep, body = raw.partition(b"\n\n")
    text = head.decode("utf-8", errors="replace")
    if body:
        decoded = _decode(body)
        text += "\n\n" + (decoded if decoded is not None else "[binary body omitted]")
    return text


def _burp_items(path: Path):
    try:
        root = ET.parse(path).getroot()
    except ET.ParseError:
        return None
    if root.tag != "items":
        return None
    docs = []
    for n, item in enumerate(root.iter("item"), 1):
        parts = []
        for tag in ("request", "response"):
            el = item.find(tag)
            if el is None or not (el.text or "").strip():
                continue
            raw = base64.b64decode(el.text) if el.get("base64") == "true" else el.text.encode("utf-8", "replace")
            parts.append(_http_text(raw))
        if parts:
            docs.append((f"{path.name}#item{n}", "\n\n".join(parts)))
    return docs


def _har_entries(path: Path):
    try:
        entries = json.loads(path.read_text(encoding="utf-8", errors="replace"))["log"]["entries"]
    except (ValueError, KeyError, TypeError):
        return None
    docs = []
    for n, e in enumerate(entries, 1):
        req, res = e.get("request", {}), e.get("response", {})
        lines = [f"{req.get('method', 'GET')} {req.get('url', '')} {req.get('httpVersion', '')}"]
        lines += [f"{h.get('name')}: {h.get('value')}" for h in req.get("headers", [])]
        lines += ["", (req.get("postData") or {}).get("text") or "", "",
                  f"{res.get('httpVersion', '')} {res.get('status', '')} {res.get('statusText', '')}"]
        lines += [f"{h.get('name')}: {h.get('value')}" for h in res.get("headers", [])]
        content = res.get("content") or {}
        body = content.get("text") or ""
        if content.get("encoding") == "base64":
            body = _decode(base64.b64decode(body)) or "[binary body omitted]"
        docs.append((f"{path.name}#entry{n}", "\n".join(lines + ["", body])))
    return docs


def _docx_text(path: Path) -> str | None:
    try:
        xml = zipfile.ZipFile(path).read("word/document.xml").decode("utf-8", errors="replace")
    except (zipfile.BadZipFile, KeyError):
        return None
    xml = re.sub(r"</w:p>", "\n", xml)
    return re.sub(r"<[^>]+>", "", xml)


def _pdf_text(path: Path) -> str | None:
    if not shutil.which("pdftotext"):
        return None
    out = subprocess.run(["pdftotext", "-layout", str(path), "-"], capture_output=True, timeout=120)
    return out.stdout.decode("utf-8", errors="replace") if out.returncode == 0 else None


def load_documents(paths: list[str], max_docs: int = 200, max_bytes: int = 20_000_000):
    """Return ``(documents, skipped)``: documents are (name, text); skipped counts reasons."""
    files: list[Path] = []
    for p in paths:
        path = Path(p).expanduser()
        if path.is_dir():
            files += sorted(f for f in path.rglob("*") if f.is_file() and not any(x.startswith(".") for x in f.parts))
        elif path.is_file():
            files.append(path)
        else:
            raise SystemExit(f"no such file or folder: {p}")
    docs: list[tuple[str, str]] = []
    skipped: Counter = Counter()
    for f in files:
        if len(docs) >= max_docs:
            skipped["over --max-docs"] += 1
            continue
        if f.stat().st_size > max_bytes:
            skipped["too large"] += 1
            continue
        ext = f.suffix.lower()
        found = None
        if ext == ".xml":
            found = _burp_items(f)
        elif ext == ".har":
            found = _har_entries(f)
        elif ext == ".docx":
            text = _docx_text(f)
            found = [(f.name, text)] if text else []
        elif ext == ".pdf":
            text = _pdf_text(f)
            if text is None:
                skipped["pdf (install pdftotext to include)"] += 1
                continue
            found = [(f.name, text)]
        if found is None:
            text = _decode(f.read_bytes())
            if text is None:
                skipped["binary"] += 1
                continue
            found = [(f.name, text)]
        for name, text in found:
            if text.strip() and len(docs) < max_docs:
                docs.append((name, text))
    return docs, skipped


def pieces(text: str, max_chars: int, max_pieces: int) -> list[str]:
    """Split at line breaks into request-sized pieces."""
    out, cur, size = [], [], 0
    for line in text.splitlines(keepends=True):
        while len(line) > max_chars:                    # one enormous line (minified JS, base64)
            if cur:
                out.append("".join(cur))
                cur, size = [], 0
            out.append(line[:max_chars])
            line = line[max_chars:]
        if size + len(line) > max_chars and cur:
            out.append("".join(cur))
            cur, size = [], 0
        cur.append(line)
        size += len(line)
    if cur:
        out.append("".join(cur))
    return [p for p in out if p.strip()][:max_pieces]


# ---------------------------------------------------------------------------
# leak checks (no labels needed)
# ---------------------------------------------------------------------------
def without_surrogates(anon: str, surrogates) -> str:
    """Blank out our own surrogates, so a made-up "Taylor Lowell" is not reported as the real "taylor"."""
    for s in sorted(surrogates, key=len, reverse=True):
        if s:
            anon = anon.replace(s, " " * len(s))
    return anon


def term_leaks(anon: str, terms: list[str]) -> Counter:
    low = anon.lower()
    return Counter({t: low.count(t.lower()) for t in terms if t and t.lower() in low})


def variant_leaks(anon: str, originals) -> Counter:
    """Replaced values that still occur, as a whole token, in the anonymized text in any letter case."""
    low = anon.lower()
    out: Counter = Counter()
    for original, _etype in originals:
        needle = original.lower()
        if len(needle) >= 4 and needle in low:
            n = len(re.findall(r"(?<![a-z0-9])" + re.escape(needle) + r"(?![a-z0-9])", low))
            if n:
                out[original] = n
    return out


def component_leaks(anon: str, originals) -> Counter:
    """Client-specific pieces of replaced domains / URLs / addresses that survive on their own."""
    low = anon.lower()
    out: Counter = Counter()
    for original, etype in originals:
        if etype not in ("DOMAIN", "URL", "EMAIL_ADDRESS"):
            continue
        for part in re.split(r"[^A-Za-z0-9-]+", original.lower()):
            if len(part) >= 5 and part not in _COMMON and not part.isdigit() \
                    and re.search(r"(?<![a-z0-9])" + re.escape(part) + r"(?![a-z0-9])", low):
                out[part] += 1
    return out


def audit_residue(anon: str, auditor, surrogates: set[str]) -> dict[str, str]:
    """What a second chain still flags in the anonymized text, minus our own surrogates."""
    found = auditor.detect(anon, contextual=True)
    return {v: t for v, t in found.items() if not any(s == v or s in v or v in s for s in surrogates)}


# ---------------------------------------------------------------------------
# local upstream model
# ---------------------------------------------------------------------------
def ask(host: str, model: str, user: str, timeout: float = 300.0, proxy: str | None = None) -> str:
    """One non-streamed chat turn against the local Ollama."""
    import httpx
    payload = {"model": model, "stream": False, "options": {"temperature": 0},
               "messages": [{"role": "system", "content": SYSTEM}, {"role": "user", "content": user}]}
    with httpx.Client(timeout=timeout, proxy=proxy, trust_env=False) as client:
        r = client.post(f"{host}/api/chat", json=payload)
        r.raise_for_status()
        return r.json().get("message", {}).get("content", "")


# ---------------------------------------------------------------------------
# the run
# ---------------------------------------------------------------------------
def run(a) -> dict:
    ollama = require_loopback(a.ollama, "Ollama endpoint")
    proxy = require_loopback(a.proxy, "HTTP proxy") if a.proxy else None
    if a.detector_model:
        os.environ["OLLAMA_MODEL"] = a.detector_model
    os.environ["OLLAMA_HOST"] = ollama
    chains = [a.chain] + ([a.audit_chain] if a.audit_chain else [])
    uses_ollama_detector = any(x.strip() in ("ollama", "llm") for c in chains for x in c.split(","))
    detector_model = os.environ.get("OLLAMA_MODEL", "qwen3:4b")
    if uses_ollama_detector and not a.no_upstream and a.upstream_model == detector_model:
        print(f"warning: the upstream model and the detector model are both {detector_model!r}; "
              "use different ones so the test model is not grading its own homework", file=sys.stderr)

    engine = harness.build_engine(a.chain, ner_model=a.ner_model, ner_threshold=a.ner_threshold)
    terms = []
    if a.must_not_leak:
        for line in Path(a.must_not_leak).expanduser().read_text(encoding="utf-8").splitlines():
            line = line.split("=")[0].strip() if "=" in line and not line.startswith("#") else line.strip()
            if line and not line.startswith("#"):
                terms.append(line)
        if a.use_scope:
            from ..detectors.scope_detector import ScopeDetector
            engine.settings.scope_file = str(Path(a.must_not_leak).expanduser())
            engine.detectors.insert(1, ScopeDetector(engine.settings))
    auditor = harness.build_engine(a.audit_chain, ner_model=a.ner_model) if a.audit_chain else None

    docs, skipped = load_documents(a.paths, max_docs=a.max_docs)
    out = Path(a.out).expanduser() / datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    details = out / "details"
    if not a.no_details:
        details.mkdir(parents=True, exist_ok=True)
        os.chmod(out, 0o700)
    else:
        out.mkdir(parents=True, exist_ok=True)

    tot: Counter = Counter()
    leak_rows: list[tuple] = []
    audit_types: Counter = Counter()
    anon_ms, chars = 0.0, 0
    n_piece = 0
    for name, text in docs:
        tot["documents"] += 1
        for piece in pieces(text, a.max_chars, a.max_pieces):
            n_piece += 1
            tag = f"{n_piece:04d}"
            t0 = time.perf_counter()
            anon = engine.anonymize(piece, is_tool_output=True)
            anon_ms += (time.perf_counter() - t0) * 1000
            chars += len(piece)
            tot["pieces"] += 1
            if engine.deanonymize(anon) != piece:
                tot["round-trip failures"] += 1
                leak_rows.append((tag, name, "round-trip", "", ""))
            originals = engine.vault.known_originals()
            real = without_surrogates(anon, [sur for sur, _ in engine.vault.all_mappings()])
            for kind, hits in (("must-not-leak term", term_leaks(real, terms)),
                               ("variant of a replaced value", variant_leaks(real, originals)),
                               ("piece of a replaced value", component_leaks(real, originals))):
                for value, count in hits.items():
                    tot[f"leak: {kind} (occurrences)"] += count
                    tot[f"leak: {kind} (pieces affected)"] += 1
                    leak_rows.append((tag, name, kind, "", value))
            if auditor is not None:
                surrogates = {s for s, _ in engine.vault.all_mappings()}
                for value, etype in audit_residue(anon, auditor, surrogates).items():
                    audit_types[etype] += 1
                    leak_rows.append((tag, name, "audit chain still flags", etype, value))
            if not a.no_details:
                (details / f"{tag}.anonymized.txt").write_text(anon, encoding="utf-8")

            if a.no_upstream:
                continue
            try:
                answer = ask(ollama, a.upstream_model, f"{a.task}\n\n-----\n{anon}", a.timeout, proxy)
            except Exception as e:      # the model being down must not lose the leak results
                tot["upstream errors"] += 1
                print(f"upstream error on {tag}: {type(e).__name__}: {e}", file=sys.stderr)
                continue
            tot["upstream answers"] += 1
            restored = engine.deanonymize(answer)
            left = [s for s, _ in engine.vault.all_mappings() if s in restored]
            if left:
                tot["answers with a surrogate left after restore"] += 1
            tot["surrogates the model used (restored)"] += sum(1 for s, _ in engine.vault.all_mappings() if s in answer)
            if not a.no_details:
                (details / f"{tag}.answer.restored.txt").write_text(restored, encoding="utf-8")
                (details / f"{tag}.answer.as-received.txt").write_text(answer, encoding="utf-8")
                if a.compare_raw:
                    try:
                        raw_answer = ask(ollama, a.upstream_model, f"{a.task}\n\n-----\n{piece}", a.timeout, proxy)
                        (details / f"{tag}.answer.from-raw.txt").write_text(raw_answer, encoding="utf-8")
                    except Exception as e:
                        print(f"raw comparison failed on {tag}: {e}", file=sys.stderr)

    mappings = engine.export()
    by_type = Counter(m["entity_type"] for m in mappings)
    summary = {
        "chain": a.chain, "audit_chain": a.audit_chain or None,
        "upstream_model": None if a.no_upstream else a.upstream_model, "ollama": ollama,
        "scope_seed_used": bool(a.use_scope and a.must_not_leak), "must_not_leak_terms": len(terms),
        "documents": tot["documents"], "pieces": tot["pieces"], "characters": chars, "skipped_files": dict(skipped),
        "values_replaced": len(mappings), "values_replaced_by_type": dict(by_type.most_common()),
        "anonymize_ms_per_1k_chars": round(anon_ms / max(1, chars) * 1000, 1),
        "detector_failures": engine.detector_failures(),
        "counts": {k: v for k, v in sorted(tot.items()) if k not in ("documents", "pieces")},
        "audit_chain_flags_by_type": dict(audit_types.most_common()),
    }
    lines = [
        "Anonproxy real-data test - counts only, no values from your data",
        f"chain {a.chain}" + (f" | audited by {a.audit_chain}" if a.audit_chain else "")
        + ("" if a.no_upstream else f" | upstream {a.upstream_model} at {ollama}"),
        f"{tot['documents']} documents, {tot['pieces']} pieces, {chars} characters"
        + (f"; skipped files: {dict(skipped)}" if skipped else ""),
        f"values replaced: {len(mappings)}  {dict(by_type.most_common())}",
        f"anonymize time: {summary['anonymize_ms_per_1k_chars']} ms per 1,000 characters",
        "",
        "leak checks",
    ]
    for label in ("must-not-leak term", "variant of a replaced value", "piece of a replaced value"):
        if label == "must-not-leak term" and not terms:
            lines.append("  must-not-leak terms: none given (pass --must-not-leak for the strongest check)")
            continue
        lines.append(f"  {label}: {tot[f'leak: {label} (occurrences)']} occurrences "
                     f"({tot[f'leak: {label} (pieces affected)']} value/piece pairs)")
    if a.audit_chain:
        lines.append(f"  audit chain still flags: {sum(audit_types.values())} values "
                     f"{dict(audit_types.most_common())} - candidates to review, not confirmed leaks")
    lines.append(f"  round-trip failures: {tot['round-trip failures']}")
    if not a.no_upstream:
        lines += ["", "local model",
                  f"  answers: {tot['upstream answers']}  errors: {tot['upstream errors']}",
                  f"  surrogates the model used in its answers: {tot['surrogates the model used (restored)']}",
                  "  answers with a surrogate left after restore: "
                  f"{tot['answers with a surrogate left after restore']}"]
    if engine.detector_failures():
        lines.append(f"\ndetector failures: {engine.detector_failures()}")
    text = "\n".join(lines) + "\n"
    (out / "summary.txt").write_text(text, encoding="utf-8")
    (out / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    if not a.no_details:
        with open(details / "leak_candidates.tsv", "w", encoding="utf-8") as fh:
            fh.write("piece\tdocument\tcheck\ttype\tvalue\n")
            for row in leak_rows:
                fh.write("\t".join(str(x).replace("\t", " ").replace("\n", " ") for x in row) + "\n")
        with open(details / "mappings.tsv", "w", encoding="utf-8") as fh:
            fh.write("type\tconfidence\toriginal\tsurrogate\n")
            for m in mappings:
                fh.write(f"{m['entity_type']}\t{m.get('confidence', '')}\t{m['original']!r}\t{m['surrogate']!r}\n")
    print(text)
    print(f"summary (safe to share): {out / 'summary.txt'}")
    if not a.no_details:
        print(f"details (REAL DATA - keep local, do not paste into a hosted assistant): {details}")
    summary["out"] = str(out)
    return summary


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m anonproxy.evalkit.realworld", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("paths", nargs="+", help="files or folders: Burp XML exports, HAR, text, .docx, .pdf")
    p.add_argument("--upstream-model", help="Ollama model that plays the hosted LLM (e.g. llama3.1:8b)")
    p.add_argument("--no-upstream", action="store_true", help="only anonymize and check; send nothing to a model")
    p.add_argument("--chain", default="regex,ner", help="detector chain under test (default: regex,ner)")
    p.add_argument("--audit-chain", default="",
                   help="second chain that re-reads the anonymized text, e.g. regex,ollama")
    p.add_argument("--ner-model", default=os.environ.get("ANONPROXY_NER_MODEL", ""), help="model for the 'ner' backend")
    p.add_argument("--ner-threshold", type=float)
    p.add_argument("--detector-model", help="Ollama model for the 'ollama' detector backend (default: OLLAMA_MODEL)")
    p.add_argument("--must-not-leak", help="file of terms that must never survive, one per line (scope-file format)")
    p.add_argument("--use-scope", action="store_true", help="also feed that file to the engine as the scope seed")
    p.add_argument("--task", default=DEFAULT_TASK, help="what the local model is asked to do with each piece")
    p.add_argument("--compare-raw", action="store_true",
                   help="also ask the local model with the raw text, to judge what anonymization costs")
    p.add_argument("--max-chars", type=int, default=8000, help="size of one piece sent to the model")
    p.add_argument("--max-pieces", type=int, default=4, help="pieces taken from one document")
    p.add_argument("--max-docs", type=int, default=200)
    p.add_argument("--timeout", type=float, default=300.0)
    p.add_argument("--ollama", default=os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"))
    p.add_argument("--proxy", help="send the model traffic through a local HTTP proxy, e.g. Burp on "
                   "http://127.0.0.1:8080, so the exchange is logged")
    p.add_argument("--out", default="~/.anonproxy/realtest")
    p.add_argument("--no-details", action="store_true", help="write only the counts, nothing containing real values")
    a = p.parse_args(argv)
    if not a.no_upstream and not a.upstream_model:
        p.error("give --upstream-model, or --no-upstream to skip the model")
    try:
        run(a)
    except harness.ChainUnavailable as e:
        print(f"cannot start: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
