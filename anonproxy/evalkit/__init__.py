"""
Detection eval kit: a labelled synthetic pentest corpus and a harness that
scores any detector chain on it.

    python -m anonproxy.evalkit generate --split eval --n 500 --out eval.jsonl
    python -m anonproxy.evalkit run --data eval.jsonl --chain regex --chain regex,ollama

See ``synth`` for the corpus and ``harness`` for the metrics.
"""
from .harness import build_engine, evaluate, load_jsonl
from .metrics import Report, score_sample
from .synth import ALL_LABELS, CONTEXT_LABELS, FLOOR_LABELS, Sample, generate, write_jsonl

__all__ = [
    "ALL_LABELS", "CONTEXT_LABELS", "FLOOR_LABELS", "Report", "Sample", "build_engine",
    "evaluate", "generate", "load_jsonl", "score_sample", "write_jsonl",
]
