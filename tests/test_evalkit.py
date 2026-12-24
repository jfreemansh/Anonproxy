"""Eval kit: synthetic corpus, scoring, harness, and the regex-floor eval gate."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from anonproxy.evalkit import CONTEXT_LABELS, FLOOR_LABELS, generate, harness, score_sample, synth, write_jsonl
from anonproxy.evalkit.__main__ import main as evalkit_main


# -- corpus ------------------------------------------------------------------
@pytest.mark.parametrize("split", ["train", "eval"])
def test_spans_are_exact_ordered_and_disjoint_from_keeps(split):
    for s in generate(400, split, seed=3):
        prev = 0
        for start, end, label in s.spans:
            assert prev <= start < end <= len(s.text), s.template
            assert s.text[start:end] == s.text[start:end].strip(), s.template
            assert label in CONTEXT_LABELS + FLOOR_LABELS, label
            prev = end
        for start, end in s.keep:
            assert 0 <= start < end <= len(s.text)
            assert not any(start < e and end > b for b, e, _ in s.spans), s.template


def test_generation_is_deterministic_and_seeded():
    a = [s.to_json() for s in generate(60, "train", seed=5)]
    assert a == [s.to_json() for s in generate(60, "train", seed=5)]
    assert a != [s.to_json() for s in generate(60, "train", seed=6)]


def test_every_template_and_context_label_is_exercised():
    samples = generate(300, "eval", seed=1)
    assert {s.template.split("+")[0] for s in samples} == set(synth.template_names("eval"))
    assert {lab for s in samples for _, _, lab in s.spans} >= set(CONTEXT_LABELS)


def test_eval_split_is_held_out_from_train():
    train, ev = generate(600, "train", seed=1), generate(600, "eval", seed=1)
    assert not any(s.heldout for s in train)
    assert any(s.heldout for s in ev)
    def parts(samples):
        return {name for s in samples for name in s.template.split("+")}
    assert parts([s for s in ev if s.heldout]).isdisjoint(parts(train))   # held-out is never mixed with shared

    def values(samples, label):
        return {s.text[a:b] for s in samples for a, b, lab in s.spans if lab == label}
    # vocabulary pools are partitioned, so no eval person or org appears in training
    assert values(train, "PERSON").isdisjoint(values(ev, "PERSON"))
    assert values(train, "ORGANIZATION").isdisjoint(values(ev, "ORGANIZATION"))
    for pool in (synth._FIRST, synth._LAST, synth._ROLES, synth._ORG_A, synth._PW_WORDS):
        assert set(synth._pool(pool, "train")).isdisjoint(synth._pool(pool, "eval"))


# -- scoring -----------------------------------------------------------------
TEXT = "nmap DC01 as jnovak pw Leto2025! on DC01x at 14:23:01"
SPANS = [(5, 9, "HOSTNAME"), (13, 19, "USERNAME"), (23, 32, "CREDENTIAL")]
KEEP = [(0, 4), (45, 53)]


def test_score_caught_partial_missed():
    sc = score_sample(TEXT, SPANS, KEEP, ["DC01", "Leto2025"])
    assert sc.caught == [("DC01", "HOSTNAME")]
    assert sc.partial == [("Leto2025!", "CREDENTIAL")]      # the '!' still leaks
    assert sc.missed == [("jnovak", "USERNAME")]
    assert sc.leaked and not sc.over and not sc.keep_mangled


def test_score_uses_engine_word_boundaries():
    # "DC01" must not be replaced inside "DC01x", exactly as Engine.anonymize behaves
    sc = score_sample(TEXT, SPANS, KEEP, ["DC01"])
    assert sc.replacements == 1


def test_score_over_redaction_and_mangled_keeps():
    sc = score_sample(TEXT, SPANS, KEEP, ["DC01", "jnovak", "Leto2025!", "nmap", "14:23:01", "pw"])
    assert not sc.leaked
    assert sorted(sc.over) == ["14:23:01", "nmap", "pw"]
    assert sorted(sc.keep_mangled) == ["14:23:01", "nmap"]


def test_report_aggregates_rates():
    rep = harness.Report(chain="x")
    rep.add(score_sample(TEXT, SPANS, KEEP, ["DC01", "nmap"]), heldout=True, ms=2.0, chars=len(TEXT))
    assert rep.context_recall == pytest.approx(1 / 3)
    assert rep.floor_recall is None
    assert rep.over_rate == pytest.approx(0.5)
    assert rep.keep_mangled_rate == pytest.approx(0.5)
    assert rep.leaky_samples == 1 and rep.heldout["caught"] == 1
    js = rep.to_json()
    assert js["top_missed"][0]["label"] in ("USERNAME", "CREDENTIAL")
    json.dumps(js)


# -- harness -----------------------------------------------------------------
def test_load_jsonl_expands_secret_strings(tmp_path):
    p = tmp_path / "real.jsonl"
    p.write_text(json.dumps({"text": "DC01 talks to DC01 not DC012",
                             "secrets": [{"text": "DC01", "label": "hostname"}]}) + "\n")
    (row,) = harness.load_jsonl(str(p))
    assert row["spans"] == [(0, 4, "HOSTNAME"), (14, 18, "HOSTNAME")]


def test_load_jsonl_rejects_bad_spans(tmp_path):
    p = tmp_path / "bad.jsonl"
    p.write_text(json.dumps({"text": "abc", "spans": [{"start": 1, "end": 9, "label": "X"}]}) + "\n")
    with pytest.raises(ValueError):
        harness.load_jsonl(str(p))


def test_unavailable_backends_fail_loudly_instead_of_scoring_regex_only(monkeypatch):
    monkeypatch.delenv("ANONPROXY_NER_MODEL", raising=False)
    with pytest.raises(harness.ChainUnavailable):
        harness.build_engine("regex,ner")
    with pytest.raises(harness.ChainUnavailable):
        harness.build_engine("regex,no-such-backend")


def test_scope_seed_from_environment_cannot_flatter_the_score(monkeypatch):
    monkeypatch.setenv("ANONPROXY_SCOPE", "DC01,jnovak")
    engine = harness.build_engine("regex")
    assert [d.name for d in engine.detectors] == ["regex"]


def test_detect_does_not_write_the_vault():
    engine = harness.build_engine("regex")
    assert engine.detect("host 10.20.30.40 up") == {"10.20.30.40": "IP_ADDRESS"}
    assert engine.vault.known_originals() == []


def test_cli_generate_run_and_gate(tmp_path, capsys):
    data, out = str(tmp_path / "eval.jsonl"), str(tmp_path / "report.json")
    assert evalkit_main(["generate", "--split", "eval", "--n", "80", "--seed", "2", "--out", data]) == 0
    assert evalkit_main(["run", "--data", data, "--chain", "regex", "--json", out, "--show", "3"]) == 0
    assert "context" in capsys.readouterr().out
    (rep,) = json.load(open(out))
    assert rep["samples"] == 80 and rep["by_label"]["IP_ADDRESS"]["recall"] == 1.0
    # the regex floor alone cannot meet a contextual recall bar -> non-zero exit
    assert evalkit_main(["run", "--data", data, "--min-context-recall", "0.9"]) == 1


# -- eval gate: the deterministic floor on the held-out corpus ------------------
@pytest.fixture(scope="module")
def floor_report(tmp_path_factory):
    path = str(tmp_path_factory.mktemp("evalkit") / "eval.jsonl")
    write_jsonl(generate(400, "eval", seed=11), path)
    return harness.evaluate(harness.load_jsonl(path), "regex")


@pytest.mark.parametrize("label", ["IP_ADDRESS", "EMAIL_ADDRESS", "HASH", "MAC_ADDRESS", "DOMAIN"])
def test_floor_never_leaks_structured_types(floor_report, label):
    c = floor_report.by_label[label]
    assert c["partial"] == 0 and c["missed"] == 0, floor_report.missed.most_common(5)


def test_floor_recall_and_precision_do_not_regress(floor_report):
    # Ratchets, set just under the measured values (100% / 6.1% / 9.7% when written).
    # Tighten them as the floor improves; a drop means a regex change cost recall
    # or started mangling benign tool output.
    assert floor_report.floor_recall >= 0.999
    assert floor_report.keep_mangled_rate <= 0.08
    assert floor_report.over_rate <= 0.12
