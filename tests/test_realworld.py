"""Local real-data test: loaders, the label-free leak checks, locality guard, and a full run."""
import base64
import json
import os
import sys
import zipfile
from collections import Counter

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from anonproxy.evalkit import realworld as rw

REQ = b"GET /admin HTTP/1.1\r\nHost: portal.acme-bank.sk\r\nCookie: sid=abc123def456\r\n\r\n"
RES = b"HTTP/1.1 200 OK\r\nServer: nginx\r\n\r\nwelcome jnovak, your host is DC01 (10.20.30.40)"
PNG = b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n\x89PNG\x00\x00\x00binary"


def _burp(tmp_path):
    def item(req, res):
        return (f"<item><url>x</url><request base64=\"true\">{base64.b64encode(req).decode()}</request>"
                f"<response base64=\"true\">{base64.b64encode(res).decode()}</response></item>")
    p = tmp_path / "export.xml"
    p.write_text(f"<?xml version=\"1.0\"?><items>{item(REQ, RES)}{item(REQ, PNG)}</items>")
    return p


# -- locality ------------------------------------------------------------------
def test_only_loopback_endpoints_are_accepted():
    assert rw.require_loopback("127.0.0.1:11434", "x") == "http://127.0.0.1:11434"
    assert rw.require_loopback("http://localhost:11434/", "x") == "http://localhost:11434"
    for remote in ("http://10.1.2.3:11434", "https://8.8.8.8", "192.168.1.10:8080"):
        with pytest.raises(SystemExit):
            rw.require_loopback(remote, "Ollama endpoint")


# -- loaders -------------------------------------------------------------------
def test_burp_export_becomes_one_document_per_item_and_binary_bodies_are_dropped(tmp_path):
    docs, skipped = rw.load_documents([str(_burp(tmp_path))])
    assert [n for n, _ in docs] == ["export.xml#item1", "export.xml#item2"]
    assert "portal.acme-bank.sk" in docs[0][1] and "welcome jnovak" in docs[0][1]
    assert "[binary body omitted]" in docs[1][1] and "PNG" not in docs[1][1]
    assert not skipped


def test_har_text_docx_and_binary_files(tmp_path):
    har = {"log": {"entries": [{"request": {"method": "POST", "url": "https://x.acme.sk/login", "headers": [],
                                            "postData": {"text": "user=jnovak"}},
                                "response": {"status": 200, "headers": [{"name": "Server", "value": "IIS"}],
                                             "content": {"text": base64.b64encode(b"ok DC01").decode(),
                                                         "encoding": "base64"}}}]}}
    (tmp_path / "a.har").write_text(json.dumps(har))
    (tmp_path / "notes.txt").write_text("shell on DC01 as jnovak")
    (tmp_path / "blob.bin").write_bytes(b"\x00\x01\x02" * 100)
    with zipfile.ZipFile(tmp_path / "report.docx", "w") as z:
        z.writestr("word/document.xml",
                   "<w:document><w:p><w:t>Client: Acme Bank</w:t></w:p><w:p><w:t>DC01</w:t></w:p></w:document>")
    (tmp_path / ".hidden").write_text("ignored")
    docs, skipped = rw.load_documents([str(tmp_path)])
    by = dict(docs)
    assert "user=jnovak" in by["a.har#entry1"] and "ok DC01" in by["a.har#entry1"]
    assert by["notes.txt"] == "shell on DC01 as jnovak"
    assert by["report.docx"].split() == ["Client:", "Acme", "Bank", "DC01"]
    assert skipped == Counter({"binary": 1}) and ".hidden" not in by


def test_pieces_split_on_lines_and_cap_the_count():
    text = "".join(f"line {i}\n" for i in range(100))
    out = rw.pieces(text, max_chars=200, max_pieces=3)
    assert len(out) == 3 and all(len(p) <= 200 and p.endswith("\n") for p in out)
    assert rw.pieces("x" * 1000, 300, 10) == ["x" * 300, "x" * 300, "x" * 300, "x" * 100]


# -- label-free leak checks ---------------------------------------------------------
def test_variant_and_component_leak_checks():
    originals = [("DC01.acme-bank.local", "DOMAIN"), ("JNovak", "USERNAME"), ("ab", "USERNAME")]
    anon = "host h1.pentest.local; later dc01.ACME-BANK.local again, user jnovak, administrators, acme-bank intranet"
    assert rw.variant_leaks(anon, originals) == Counter({"DC01.acme-bank.local": 1, "JNovak": 1})
    assert rw.component_leaks(anon, originals) == Counter({"acme-bank": 1})
    assert rw.variant_leaks("jnovakova and the administrators", originals) == Counter()   # whole tokens only
    assert rw.term_leaks("Acme Bank and ACME BANK", ["acme bank", "nothere"]) == Counter({"acme bank": 2})


def test_surrogates_are_blanked_before_the_leak_checks():
    anon = "fullName Taylor Lowell, owner taylor"
    real = rw.without_surrogates(anon, {"Taylor Lowell"})
    assert len(real) == len(anon) and "Taylor Lowell" not in real
    assert rw.variant_leaks(real, [("Taylor", "PERSON")]) == Counter({"Taylor": 1})     # only the real one


def test_audit_ignores_our_own_surrogates():
    class Auditor:
        def detect(self, text, contextual=True):
            return {"h1.pentest.local": "DOMAIN", "DC01": "HOSTNAME", "u8f3k2a": "USERNAME"}
    assert rw.audit_residue("x", Auditor(), {"h1.pentest.local", "u8f3k2a"}) == {"DC01": "HOSTNAME"}


# -- full run ------------------------------------------------------------------
def _args(tmp_path, *extra):
    import argparse
    ns = argparse.Namespace(
        paths=[str(_burp(tmp_path))], upstream_model="test-model", no_upstream=False, chain="regex", audit_chain="",
        ner_model="", ner_threshold=None, detector_model=None, must_not_leak=None, use_scope=False,
        task="summarise", compare_raw=False, max_chars=8000, max_pieces=4, max_docs=200, timeout=5.0,
        ollama="http://127.0.0.1:11434", proxy=None, out=str(tmp_path / "out"), no_details=False)
    for k, v in extra:
        setattr(ns, k, v)
    return ns


def test_run_reports_leaks_restores_answers_and_keeps_values_out_of_the_summary(tmp_path, monkeypatch):
    sent = []

    def fake_ask(host, model, user, timeout=0, proxy=None):
        sent.append(user)
        return "I saw this:\n" + user          # the model repeats its whole context
    monkeypatch.setattr(rw, "ask", fake_ask)
    terms = tmp_path / "terms.txt"
    terms.write_text("# client\nDC01=HOSTNAME\nacme-bank\njnovak\n")
    summary = rw.run(_args(tmp_path, ("must_not_leak", str(terms))))

    # nothing the regex floor owns reached the model
    assert sent
    assert all("10.20.30.40" not in s and "portal.acme-bank.sk" not in s and "abc123def456" not in s for s in sent)
    # the bare hostname and the user name are leaks the regex-only chain cannot catch; the checks say so
    assert summary["counts"]["leak: must-not-leak term (occurrences)"] >= 2
    assert summary["counts"]["upstream answers"] == 2 and summary["values_replaced"] >= 3
    assert "round-trip failures" not in summary["counts"]
    out = summary["out"]
    text = open(os.path.join(out, "summary.txt")).read() + open(os.path.join(out, "summary.json")).read()
    for secret in ("DC01", "jnovak", "acme-bank", "10.20.30.40", "abc123def456"):
        assert secret not in text, secret
    leaks = open(os.path.join(out, "details", "leak_candidates.tsv")).read()
    assert "must-not-leak term" in leaks and "DC01" in leaks
    restored = open(os.path.join(out, "details", "0001.answer.restored.txt")).read()
    assert "10.20.30.40" in restored and "portal.acme-bank.sk" in restored      # answer came back de-anonymized
    assert "answers with a surrogate left after restore" not in summary["counts"]


def test_scope_seed_closes_the_term_leaks_and_no_details_writes_only_counts(tmp_path, monkeypatch):
    monkeypatch.setattr(rw, "ask", lambda *a, **k: "ok")
    terms = tmp_path / "terms.txt"
    terms.write_text("DC01\njnovak\n")
    summary = rw.run(_args(tmp_path, ("must_not_leak", str(terms)), ("use_scope", True), ("no_details", True)))
    assert "leak: must-not-leak term (occurrences)" not in summary["counts"]
    assert sorted(os.listdir(summary["out"])) == ["summary.json", "summary.txt"]


def test_remote_ollama_and_missing_model_are_refused(tmp_path, capsys):
    with pytest.raises(SystemExit):
        rw.run(_args(tmp_path, ("ollama", "http://10.9.8.7:11434")))
    with pytest.raises(SystemExit):
        rw.main([str(tmp_path)])                       # neither --upstream-model nor --no-upstream
    assert rw.main([str(_burp(tmp_path)), "--no-upstream", "--chain", "regex,ner", "--ner-model", "",
                    "--out", str(tmp_path / "o")]) == 2    # chain cannot start: reported, not a traceback


def test_upstream_failure_does_not_lose_the_leak_results(tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("model not loaded")
    monkeypatch.setattr(rw, "ask", boom)
    monkeypatch.delenv("ANONPROXY_NER_MODEL", raising=False)
    summary = rw.run(_args(tmp_path))
    assert summary["counts"]["upstream errors"] == 2 and summary["values_replaced"] >= 3
