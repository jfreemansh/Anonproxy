"""
In-process contextual NER — a fine-tuned token classifier run with ONNX Runtime.

This is the "fully integrated" alternative to the Ollama backend: no daemon, no
torch, no generation. A small encoder tags the context-dependent entities the
regex floor cannot see (bare hostnames, org / project names, people, usernames,
unlabelled credentials) in a single forward pass per chunk, deterministically.

Train and export the model with ``training/train_ner.py`` (or the Colab
notebook next to it), then point the backend at the exported directory:

    pip install "anonproxy[ner]"
    ANONPROXY_DETECTORS=regex,ner ANONPROXY_NER_MODEL=~/.anonproxy/models/pentest-ner

The directory holds ``model.onnx`` (or ``model.int8.onnx``), ``tokenizer.json``
and ``labels.json``. ``ANONPROXY_NER_MODEL`` may also name the ``.onnx`` file
directly to pick a specific variant.

Recall can be traded against over-redaction with ``ANONPROXY_NER_THRESHOLD``:
a token is treated as sensitive when the model's probability that it is *not*
plain text reaches the threshold (default 0.5; lower = catch more).
"""
from __future__ import annotations

import json
import logging
import re
import threading
from pathlib import Path

log = logging.getLogger("anonproxy.detectors.ner")

# Edge characters that are never part of a hostname / name / username. Not
# applied to credentials, where trailing punctuation is usually real.
_EDGE = " \t\r\n\"'`()[]{}<>,;:|=\\/-"
# Company-form abbreviations whose final dot belongs to the name ("Acme s.r.o.",
# "Acme Inc."), unlike a sentence-ending dot after "DC01." or "Acme Bank.".
_ORG_DOT = re.compile(r"(?:(?:[A-Za-z]\.){2,}|\b(?:inc|ltd|co|corp|spol|bros|plc|pty|llc|gmbh|intl)\.)$",
                      re.IGNORECASE)


def decode_entities(text: str, offsets, labels: list[str], probs, threshold: float = 0.5,
                    ) -> list[tuple[int, int, str, float]]:
    """Turn per-token class probabilities into character spans.

    ``offsets`` are (start, end) per token, ``labels`` the class names
    (``O``, ``B-X``, ``I-X``), ``probs`` one probability row per token. Returns
    (start, end, entity_type, confidence), with whitespace trimmed.

    A token is an entity token when ``1 - P(O) >= threshold``; its type is the
    most probable non-O class. Adjacent entity tokens of one type merge unless
    the later one is tagged ``B-`` — an ``I-`` straight after ``O`` still opens
    an entity, because a dropped ``B-`` must not become a leak.
    """
    o_idx = labels.index("O")
    spans: list[list] = []   # [start, end, type, min_conf]
    prev_end = None
    for (start, end), row in zip(offsets, probs, strict=False):
        if end <= start:              # special token / padding
            continue
        p_entity = 1.0 - float(row[o_idx])
        if p_entity < threshold:
            prev_end = None
            continue
        best = max((i for i in range(len(labels)) if i != o_idx), key=lambda i: row[i])
        tag, _, etype = labels[best].partition("-")
        if spans and prev_end is not None and spans[-1][2] == etype and tag != "B" \
                and not text[prev_end:start].strip():
            spans[-1][1] = end
            spans[-1][3] = min(spans[-1][3], p_entity)
        elif spans and prev_end is not None and spans[-1][2] == etype and start < spans[-1][1]:
            spans[-1][1] = max(spans[-1][1], end)   # overlapping sub-token offsets
        else:
            spans.append([start, end, etype, p_entity])
        prev_end = end

    out = []
    for start, end, etype, conf in spans:
        strip = " \t\r\n" if etype == "CREDENTIAL" else _EDGE
        while start < end and text[start] in strip:
            start += 1
        if etype == "ORGANIZATION" and text[end:end + 1] == "." and _ORG_DOT.search(text[start:end + 1]):
            end += 1                              # the model stopped before the dot of "Inc."
        while end > start and (text[end - 1] in strip or (
                etype != "CREDENTIAL" and text[end - 1] == "."
                and not (etype == "ORGANIZATION" and _ORG_DOT.search(text[start:end])))):
            end -= 1
        if end > start:
            out.append((start, end, etype, conf))
    return out


class NerDetector:
    name = "ner"
    calibrated = True    # confidence is a softmax probability; the engine may trust high values

    def __init__(self, settings):
        self.settings = settings
        self._session = None
        self._tokenizer = None
        self._labels: list[str] = []
        self._max_tokens = 1024
        self._load_failed = False
        self._lock = threading.Lock()
        self._reason = ""
        self._onnx_path = ""

    preload = True       # in-process: if it cannot load at start-up it never will (see chain_problems)

    def _resolve(self) -> Path:
        # a file, a folder, the name of an installed model, or - when nothing
        # is set - the default model under ~/.anonproxy/models
        from ..models import resolve
        return resolve(getattr(self.settings, "ner_model", "") or "")

    def _load(self) -> None:
        if self._session is not None:
            return
        with self._lock:
            if self._session is not None:
                return
            import onnxruntime as ort  # lazy: optional dependency
            from tokenizers import Tokenizer  # lazy: optional dependency
            onnx_path = self._resolve()
            meta = json.loads((onnx_path.parent / "labels.json").read_text())
            self._labels = list(meta["labels"])
            self._max_tokens = int(meta.get("max_length", 1024))
            tok = Tokenizer.from_file(str(onnx_path.parent / "tokenizer.json"))
            tok.no_truncation()
            tok.no_padding()
            self._tokenizer = tok
            self._session = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
            self._inputs = {i.name for i in self._session.get_inputs()}
            self._onnx_path = str(onnx_path)

    def available(self) -> bool:
        if self._session is not None:
            return True
        if self._load_failed:
            return False
        try:
            self._load()
            self._reason = f"using {self._onnx_path}"
            return True
        except ImportError as e:
            self._load_failed = True
            self._reason = f"unavailable ({e}); install the packages: pip install onnxruntime tokenizers numpy"
            return False
        except Exception as e:
            self._load_failed = True
            self._reason = f"unavailable ({e})"
            return False

    def _predict(self, chunk: str) -> list[tuple[int, int, str, float]]:
        import numpy as np
        enc = self._tokenizer.encode(chunk)
        if len(enc.ids) > self._max_tokens and len(chunk) > 64:
            # Token-dense text (hex, base64) can overflow the model window even
            # inside a 1500-char chunk. Truncating would silently drop coverage,
            # so split and recurse instead; the overlap keeps a straddling
            # entity whole in one half.
            mid, lap = len(chunk) // 2, min(100, len(chunk) // 8)
            left = self._predict(chunk[:mid + lap])
            right = [(s + mid - lap, e + mid - lap, t, c) for s, e, t, c in self._predict(chunk[mid - lap:])]
            return left + right
        feed = {"input_ids": np.asarray([enc.ids], dtype=np.int64),
                "attention_mask": np.asarray([enc.attention_mask], dtype=np.int64)}
        if "token_type_ids" in self._inputs:
            feed["token_type_ids"] = np.zeros_like(feed["input_ids"])
        logits = self._session.run(None, {k: v for k, v in feed.items() if k in self._inputs})[0][0]
        logits = logits - logits.max(axis=-1, keepdims=True)
        probs = np.exp(logits)
        probs /= probs.sum(axis=-1, keepdims=True)
        return decode_entities(chunk, enc.offsets, self._labels, probs,
                               float(getattr(self.settings, "ner_threshold", 0.5)))

    def detect(self, text: str):
        from . import Match, chunk_text
        self._load()
        best: dict[str, tuple[str, float]] = {}
        for chunk in chunk_text(text):
            for start, end, etype, conf in self._predict(chunk):
                value = chunk[start:end]
                if value not in best or conf > best[value][1]:
                    best[value] = (etype, conf)
        return [Match(text=v, entity_type=t, source="ner", confidence=c) for v, (t, c) in best.items()]

    def status(self) -> dict:
        ok = self.available()
        return {"available": ok, "model": self._onnx_path or getattr(self.settings, "ner_model", ""),
                "threshold": getattr(self.settings, "ner_threshold", 0.5), "detail": self._reason}
