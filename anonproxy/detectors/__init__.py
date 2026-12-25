"""
Pluggable detection layers.

Each detector returns a list of ``Match`` and reports its own availability, so
the engine can run a configurable *chain* of them. The default chain is
``regex,ollama`` (no extra dependencies). Heavier, more accurate backends
(``gliner``, ``piiranha``, ``anonymizer-slm``, ``ner``) are optional and lazily imported,
so naming one you don't have installed degrades gracefully to a warning rather
than an import error.

Add a backend by writing a class with ``name``, ``available()``, ``detect()``
and ``status()`` and registering it in ``_REGISTRY``.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Callable

log = logging.getLogger("anonproxy.detectors")


@dataclass(frozen=True)
class Match:
    text: str          # the exact substring detected
    entity_type: str   # IP_ADDRESS, HASH, HOSTNAME, ...
    source: str        # "regex" | "ollama" | "gliner" | "piiranha" | "anonymizer-slm"
    confidence: float = 1.0


def chunk_text(text: str, size: int = 1500, overlap: int = 200) -> list[str]:
    """Split text into overlapping windows for transformer backends.

    Transformer PII models have a fixed context window (~512 tokens); handing
    them a whole 200KB HTTP response either silently truncates it (coverage
    loss — a leak) or blows memory and gets the worker OOM-killed. Chunking
    bounds memory and keeps full coverage; the overlap keeps an entity that
    straddles a boundary intact in the neighbouring window.
    """
    if len(text) <= size:
        return [text]
    step = max(1, size - overlap)
    return [text[i:i + size] for i in range(0, len(text), step)]


from .llm_detector import LLMDetector  # noqa: E402
from .regex_detector import detect as regex_detect  # noqa: E402


class RegexDetector:
    """The deterministic floor — always available, no dependencies."""
    name = "regex"
    floor = True

    def __init__(self, settings):
        self.settings = settings

    def available(self) -> bool:
        return True

    takes_raw = True   # detect() accepts the original next to the engine's unescaped copy

    def detect(self, text: str, raw: str | None = None) -> list[Match]:
        return regex_detect(text, raw)

    def status(self) -> dict:
        return {"available": True, "detail": "deterministic regex floor"}


# name -> factory(settings) -> detector instance. Factories may import optional
# dependencies lazily; if those are missing the detector's available() returns
# False with a reason, and the engine skips it.
def _make_gliner(settings):
    from .gliner_detector import GlinerDetector
    return GlinerDetector(settings)


def _make_gliner2(settings):
    from .gliner2_detector import Gliner2Detector
    return Gliner2Detector(settings)


def _make_piiranha(settings):
    from .piiranha_detector import PiiranhaDetector
    return PiiranhaDetector(settings)


def _make_openai_pii(settings):
    from .openai_pii_detector import OpenAIPrivacyFilterDetector
    return OpenAIPrivacyFilterDetector(settings)


def _make_anonymizer_slm(settings):
    from .anonymizer_slm import AnonymizerSLMDetector
    return AnonymizerSLMDetector(settings)


def _make_ner(settings):
    from .ner_detector import NerDetector
    return NerDetector(settings)


def _make_scope(settings):
    from .scope_detector import ScopeDetector
    return ScopeDetector(settings)


_REGISTRY: dict[str, Callable] = {
    "regex": lambda s: RegexDetector(s),
    "scope": _make_scope,
    "ollama": lambda s: LLMDetector(s),
    "llm": lambda s: LLMDetector(s),              # alias
    "gliner": _make_gliner,                        # original urchade GLiNER
    "gliner2": _make_gliner2,                      # SOTA Fastino GLiNER2-PII
    "piiranha": _make_piiranha,
    "openai-privacy-filter": _make_openai_pii,
    "openai-pii": _make_openai_pii,                # alias
    "anonymizer-slm": _make_anonymizer_slm,
    "anonymizer_slm": _make_anonymizer_slm,        # alias
    "ner": _make_ner,                              # fine-tuned token classifier via ONNX Runtime
    "pentest-ner": _make_ner,                      # alias
}


def build_detectors(settings) -> list:
    """Instantiate the configured detector chain, regex always first."""
    names = list(settings.detectors)
    # ensure the regex floor is present and leads the chain; auto-include the
    # scope seed (right after regex) whenever scope terms are configured.
    ordered = ["regex"] + [n for n in names if n not in ("regex",)]
    if (getattr(settings, "scope_terms", None) or getattr(settings, "scope_file", "")) \
            and "scope" not in ordered:
        ordered.insert(1, "scope")
    detectors = []
    seen = set()
    for name in ordered:
        key = name.lower()
        if key in seen:
            continue
        seen.add(key)
        factory = _REGISTRY.get(key)
        if factory is None:
            log.warning("unknown detector %r — skipping (known: %s)",
                        name, ", ".join(sorted(_REGISTRY)))
            continue
        try:
            detectors.append(factory(settings))
        except Exception as e:   # missing optional dependency, etc.
            log.warning("detector %r unavailable: %s", name, e)
    return detectors


def chain_problems(settings) -> list[str]:
    """Why the configured chain cannot run as written; empty when it can.

    ``build_detectors`` skips a backend it cannot build and logs a warning,
    which for a proxy means quietly running with less detection than the
    profile asked for. Start-up paths call this first and refuse instead.
    Network backends (Ollama) are not probed: they may come up later.
    """
    problems = []
    for name in dict.fromkeys(str(n).strip().lower() for n in settings.detectors):
        if not name or name == "regex":
            continue
        factory = _REGISTRY.get(name)
        if factory is None:
            problems.append(f"{name}: unknown detector (known: {', '.join(sorted(_REGISTRY))})")
            continue
        try:
            det = factory(settings)
            if getattr(det, "preload", False) and not det.available():
                problems.append(f"{name}: {det.status().get('detail') or 'cannot load'}")
        except Exception as e:   # missing optional dependency, bad config
            problems.append(f"{name}: {e}")
    return problems


__all__ = ["Match", "chunk_text", "regex_detect", "LLMDetector", "RegexDetector",
           "build_detectors", "chain_problems"]
