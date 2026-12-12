"""
GLiNER backend — lightweight zero-shot NER (no Ollama, runs on CPU).

Strength: you define the labels at inference time, so we ask it for exactly the
contextual entities our regex floor can't see (person, org, username, hostname…)
without training. Optional dependency:

    pip install "anonproxy[gliner]"
"""
from __future__ import annotations

import logging
import threading

log = logging.getLogger("anonproxy.detectors.gliner")

# GLiNER label -> our entity type
_LABEL_MAP = {
    "person": "PERSON",
    "organization": "ORGANIZATION",
    "company": "ORGANIZATION",
    "email": "EMAIL_ADDRESS",
    "email address": "EMAIL_ADDRESS",
    "username": "USERNAME",
    "hostname": "HOSTNAME",
    "ip address": "IP_ADDRESS",
    "credential": "CREDENTIAL",
    "password": "CREDENTIAL",
    "phone number": "IDENTIFIER",
}
_DEFAULT_LABELS = list(_LABEL_MAP.keys())


class GlinerDetector:
    name = "gliner"

    def __init__(self, settings):
        self.settings = settings
        self._model = None
        self._load_failed = False
        self._lock = threading.Lock()
        self._reason = ""
        self.labels = _DEFAULT_LABELS

    def _load(self):
        if self._model is not None:
            return
        with self._lock:
            if self._model is None:
                from gliner import GLiNER  # lazy: optional dependency
                self._model = GLiNER.from_pretrained(self.settings.gliner_model)

    def available(self) -> bool:
        if self._model is not None:
            return True
        if self._load_failed:
            return False
        try:
            self._load()
            self._reason = f"using {self.settings.gliner_model}"
            return True
        except Exception as e:
            self._load_failed = True
            self._reason = f"unavailable ({e}); pip install 'anonproxy[gliner]'"
            return False

    def detect(self, text: str):
        from . import Match, chunk_text
        self._load()
        out = []
        seen = set()
        for chunk in chunk_text(text):
            ents = self._model.predict_entities(
                chunk, self.labels, threshold=self.settings.gliner_threshold)
            for e in ents:
                etype = _LABEL_MAP.get(str(e.get("label", "")).lower(), "OTHER")
                value = e.get("text", "")
                if value and value not in seen:
                    seen.add(value)
                    out.append(Match(text=value, entity_type=etype,
                                     source="gliner", confidence=float(e.get("score", 0.5))))
        return out

    def status(self) -> dict:
        ok = self.available()
        return {"available": ok, "model": self.settings.gliner_model,
                "detail": self._reason}
