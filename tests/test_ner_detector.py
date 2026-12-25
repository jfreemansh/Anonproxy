"""The ONNX NER backend: span decoding, chunk overflow handling, availability."""
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from anonproxy.config import Settings
from anonproxy.detectors import build_detectors
from anonproxy.detectors.ner_detector import NerDetector, decode_entities

LABELS = ["O", "B-HOSTNAME", "I-HOSTNAME", "B-CREDENTIAL", "I-CREDENTIAL", "B-PERSON", "I-PERSON",
          "B-ORGANIZATION", "I-ORGANIZATION"]


def _tokens(text):
    """Whitespace tokens with offsets (leading space folded in, like SentencePiece)."""
    out, i = [], 0
    for word in text.split(" "):
        start = i - 1 if i else 0
        out.append((start, i + len(word)))
        i += len(word) + 1
    return out


def _probs(tags, p=0.9):
    rows = []
    for tag in tags:
        row = [(1 - p) / (len(LABELS) - 1)] * len(LABELS)
        row[LABELS.index(tag)] = p
        rows.append(row)
    return rows


def _decode(text, tags, **kw):
    return [(text[s:e], t) for s, e, t, _ in decode_entities(text, _tokens(text), LABELS, _probs(tags), **kw)]


def test_decode_merges_continuation_tokens_and_trims_whitespace():
    text = "owner Jan Novák logged in"
    assert _decode(text, ["O", "B-PERSON", "I-PERSON", "O", "O"]) == [("Jan Novák", "PERSON")]


def test_decode_b_tag_starts_a_new_entity_of_the_same_type():
    text = "hosts DC01 FS02 down"
    assert _decode(text, ["O", "B-HOSTNAME", "B-HOSTNAME", "O"]) == [("DC01", "HOSTNAME"), ("FS02", "HOSTNAME")]


def test_decode_i_tag_after_plain_text_still_opens_an_entity():
    # a dropped B- must not turn into a leak
    assert _decode("on DC01 now", ["O", "I-HOSTNAME", "O"]) == [("DC01", "HOSTNAME")]


def test_decode_strips_edge_punctuation_but_keeps_it_on_credentials():
    assert _decode("Host: (DC01); up", ["O", "B-HOSTNAME", "O"]) == [("DC01", "HOSTNAME")]
    assert _decode("pw Leto2025! works", ["O", "B-CREDENTIAL", "O"]) == [("Leto2025!", "CREDENTIAL")]
    assert _decode("reach DC01. Then", ["O", "B-HOSTNAME", "O"]) == [("DC01", "HOSTNAME")]


def test_decode_keeps_the_dot_of_company_forms_only():
    assert _decode("client Ipelenergo s.r.o. signed", ["O", "B-ORGANIZATION", "I-ORGANIZATION", "O"]) \
        == [("Ipelenergo s.r.o.", "ORGANIZATION")]
    assert _decode("for Radtrade Inc. only", ["O", "B-ORGANIZATION", "I-ORGANIZATION", "O"]) \
        == [("Radtrade Inc.", "ORGANIZATION")]
    assert _decode("works at Norvik Bank. Then", ["O", "O", "B-ORGANIZATION", "I-ORGANIZATION", "O"]) \
        == [("Norvik Bank", "ORGANIZATION")]
    # the model tagged "Inc" but the tokenizer split the dot off as plain text
    text = "for Radtrade Inc. only"
    offsets = [(0, 3), (3, 12), (12, 16), (16, 17), (17, 22)]
    probs = _probs(["O", "B-ORGANIZATION", "I-ORGANIZATION", "O", "O"])
    (hit,) = decode_entities(text, offsets, LABELS, probs)
    assert text[hit[0]:hit[1]] == "Radtrade Inc."


def test_decode_strips_a_dangling_hyphen():
    assert _decode("ns granit- prod", ["O", "B-HOSTNAME", "O"]) == [("granit", "HOSTNAME")]


def test_decode_threshold_trades_recall_for_precision():
    text = "on DC01 now"
    weak = [[0.6, 0.4] + [0] * 7 if i == 1 else [1] + [0] * 8 for i in range(3)]
    assert decode_entities(text, _tokens(text), LABELS, weak, threshold=0.5) == []
    (hit,) = decode_entities(text, _tokens(text), LABELS, weak, threshold=0.3)
    assert text[hit[0]:hit[1]] == "DC01" and hit[2] == "HOSTNAME" and hit[3] == pytest.approx(0.4)


def test_decode_skips_special_tokens():
    text = "DC01"
    offsets = [(0, 0), (0, 4), (0, 0)]
    probs = _probs(["B-HOSTNAME", "B-HOSTNAME", "B-HOSTNAME"])
    assert [(s, e) for s, e, _, _ in decode_entities(text, offsets, LABELS, probs)] == [(0, 4)]


def test_backend_is_registered_and_reports_why_it_is_unavailable(monkeypatch, tmp_path):
    monkeypatch.delenv("ANONPROXY_NER_MODEL", raising=False)
    monkeypatch.setenv("ANONPROXY_MODELS_DIR", str(tmp_path))      # no installed model to fall back on
    s = Settings()
    s.detectors = ["regex", "ner"]
    ner = build_detectors(s)[1]
    assert ner.name == "ner" and ner.available() is False
    detail = ner.status()["detail"]      # no model, or (without the optional packages) no onnxruntime
    assert "ANONPROXY_NER_MODEL" in detail or "pip install onnxruntime" in detail


class _FakeTokenizer:
    def encode(self, text):
        offsets = _tokens(text)
        return SimpleNamespace(ids=list(range(len(offsets))), attention_mask=[1] * len(offsets), offsets=offsets)


class _FakeSession:
    """Tags every token whose text is in ``hot`` as B-HOSTNAME."""

    def __init__(self, text_of, hot):
        self.text_of, self.hot, self.calls = text_of, hot, 0

    def run(self, _outputs, feed):
        np = pytest.importorskip("numpy")
        self.calls += 1
        words = self.text_of["chunk"].split(" ")
        logits = np.zeros((1, len(words), len(LABELS)), dtype=np.float32)
        for i, w in enumerate(words):
            logits[0, i, 1 if w in self.hot else 0] = 8.0
        assert feed["input_ids"].shape == (1, len(words))
        return [logits]


def _stub_detector(max_tokens):
    pytest.importorskip("numpy")
    det = NerDetector(Settings())
    current = {}
    det._tokenizer = _FakeTokenizer()
    det._session = _FakeSession(current, {"DC01", "FS-PRD-02"})
    det._inputs = {"input_ids", "attention_mask"}
    det._labels, det._max_tokens = LABELS, max_tokens
    real = det._tokenizer.encode

    def encode(text):
        current["chunk"] = text
        return real(text)
    det._tokenizer.encode = encode
    return det


def test_detect_returns_unique_values_with_confidence():
    det = _stub_detector(max_tokens=512)
    found = {m.text: m for m in det.detect("ping DC01 then FS-PRD-02 then DC01 again")}
    assert set(found) == {"DC01", "FS-PRD-02"}
    assert found["DC01"].entity_type == "HOSTNAME" and found["DC01"].source == "ner"
    assert found["DC01"].confidence > 0.9


def test_token_dense_chunk_is_split_not_truncated():
    # more tokens than the model window: the tail must still be scanned
    det = _stub_detector(max_tokens=40)
    text = " ".join(["aa"] * 70 + ["DC01"] + ["bb"] * 70 + ["FS-PRD-02"])
    assert {m.text for m in det.detect(text)} == {"DC01", "FS-PRD-02"}
    assert det._session.calls > 1


def test_real_tokenizers_api_supports_no_truncation_no_padding_and_offsets(tmp_path):
    # Regression guard: tokenizers 1.0 removed no_truncation/no_padding and
    # Encoding.offsets; the stub tests above cannot catch that API break.
    tok_mod = pytest.importorskip("tokenizers")
    tok = tok_mod.Tokenizer(tok_mod.models.WordLevel({"[UNK]": 0, "ping": 1, "DC01": 2}, unk_token="[UNK]"))
    tok.pre_tokenizer = tok_mod.pre_tokenizers.Whitespace()
    path = tmp_path / "tokenizer.json"
    tok.save(str(path))

    loaded = tok_mod.Tokenizer.from_file(str(path))
    loaded.no_truncation()
    loaded.no_padding()
    enc = loaded.encode("ping DC01")
    assert enc.ids == [1, 2]
    assert enc.attention_mask == [1, 1]
    assert enc.offsets == [(0, 4), (5, 9)]
