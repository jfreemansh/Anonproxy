"""
Scoring: what would actually have left the machine?

Detectors return strings, and the engine replaces every bounded occurrence of
each one. So the harness scores at the character level against the labelled
spans, using the engine's own replacement pattern:

* a labelled span is **caught** only if every character of it is replaced;
  a partly replaced span (``Summer2024`` without the ``!``) still leaks and is
  counted as **partial**;
* a replacement that touches no labelled span is **over-redaction** — it costs
  the upstream model context, and because the vault re-applies it for the whole
  engagement, one bad value is mangled everywhere;
* a **keep** span (tool name, version, CVE id, timestamp) that gets touched is
  reported separately as mangled.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field

from ..engine import replacement_pattern
from .synth import CONTEXT_LABELS, FLOOR_LABELS


@dataclass
class SampleScore:
    caught: list[tuple[str, str]] = field(default_factory=list)     # (value, label)
    partial: list[tuple[str, str]] = field(default_factory=list)
    missed: list[tuple[str, str]] = field(default_factory=list)
    over: list[str] = field(default_factory=list)                   # replaced, not labelled
    replacements: int = 0
    keep_total: int = 0
    keep_mangled: list[str] = field(default_factory=list)

    @property
    def leaked(self) -> bool:
        return bool(self.partial or self.missed)


def score_sample(text: str, spans, keep, entities) -> SampleScore:
    """Score one sample. ``spans`` are (start, end, label), ``keep`` are
    (start, end), ``entities`` is any iterable of detected strings."""
    out = SampleScore(keep_total=len(keep))
    replaced = bytearray(len(text))
    gold = bytearray(len(text))
    for s, e, _ in spans:
        gold[s:e] = b"\x01" * (e - s)

    originals = [o for o in entities if o]
    if originals:
        for m in replacement_pattern(originals).finditer(text):
            s, e = m.span()
            if e == s:
                continue
            out.replacements += 1
            replaced[s:e] = b"\x01" * (e - s)
            if not any(gold[s:e]):
                out.over.append(m.group(0))

    for s, e, label in spans:
        n = sum(replaced[s:e])
        item = (text[s:e], label)
        if n == e - s:
            out.caught.append(item)
        elif n:
            out.partial.append(item)
        else:
            out.missed.append(item)
    for s, e in keep:
        if any(replaced[s:e]):
            out.keep_mangled.append(text[s:e])
    return out


@dataclass
class Report:
    chain: str
    samples: int = 0
    leaky_samples: int = 0
    by_label: dict = field(default_factory=dict)        # label -> Counter(caught/partial/missed)
    heldout: Counter = field(default_factory=Counter)   # context labels on held-out templates
    seen: Counter = field(default_factory=Counter)      # context labels on shared templates
    replacements: int = 0
    over: Counter = field(default_factory=Counter)
    keep_total: int = 0
    keep_mangled: Counter = field(default_factory=Counter)
    missed: Counter = field(default_factory=Counter)    # (value, label) incl. partial
    latencies_ms: list = field(default_factory=list)
    chars: int = 0

    def add(self, score: SampleScore, heldout: bool = False, ms: float = 0.0, chars: int = 0) -> None:
        self.samples += 1
        self.leaky_samples += score.leaked
        for status in ("caught", "partial", "missed"):
            for value, label in getattr(score, status):
                self.by_label.setdefault(label, Counter())[status] += 1
                if label in CONTEXT_LABELS:
                    (self.heldout if heldout else self.seen)[status] += 1
                if status != "caught":
                    self.missed[(value, label)] += 1
        self.replacements += score.replacements
        self.over.update(score.over)
        self.keep_total += score.keep_total
        self.keep_mangled.update(score.keep_mangled)
        self.latencies_ms.append(ms)
        self.chars += chars

    # -- derived -----------------------------------------------------------
    @staticmethod
    def _recall(c: Counter) -> float | None:
        total = c["caught"] + c["partial"] + c["missed"]
        return c["caught"] / total if total else None

    def recall(self, labels=None) -> float | None:
        total: Counter = Counter()
        for label, c in self.by_label.items():
            if labels is None or label in labels:
                total.update(c)
        return self._recall(total)

    @property
    def context_recall(self) -> float | None:
        return self.recall(CONTEXT_LABELS)

    @property
    def floor_recall(self) -> float | None:
        return self.recall(FLOOR_LABELS)

    @property
    def over_rate(self) -> float | None:
        """Share of replacements that touched nothing sensitive."""
        return sum(self.over.values()) / self.replacements if self.replacements else None

    @property
    def keep_mangled_rate(self) -> float | None:
        return sum(self.keep_mangled.values()) / self.keep_total if self.keep_total else None

    def latency(self) -> dict:
        xs = sorted(self.latencies_ms)
        if not xs:
            return {"mean_ms": 0.0, "p95_ms": 0.0, "chars_per_s": 0.0}
        total = sum(xs)
        return {
            "mean_ms": total / len(xs),
            "p95_ms": xs[min(len(xs) - 1, int(0.95 * len(xs)))],
            "chars_per_s": self.chars / (total / 1000) if total else 0.0,
        }

    def to_json(self, top: int = 25) -> dict:
        return {
            "chain": self.chain,
            "samples": self.samples,
            "leaky_samples": self.leaky_samples,
            "recall": {"all": self.recall(), "context": self.context_recall, "floor": self.floor_recall,
                       "context_heldout_templates": self._recall(self.heldout),
                       "context_shared_templates": self._recall(self.seen)},
            "by_label": {k: {**dict(v), "recall": self._recall(v)} for k, v in sorted(self.by_label.items())},
            "over_redaction": {"replacements": self.replacements, "unlabelled": sum(self.over.values()),
                               "unique_values": len(self.over), "rate": self.over_rate,
                               "top": self.over.most_common(top)},
            "keep": {"total": self.keep_total, "mangled": sum(self.keep_mangled.values()),
                     "rate": self.keep_mangled_rate, "top": self.keep_mangled.most_common(top)},
            "top_missed": [{"value": v, "label": lab, "count": n} for (v, lab), n in self.missed.most_common(top)],
            "missed_by_label": {
                label: [{"value": v, "count": n} for (v, lab), n in self.missed.most_common() if lab == label][:top]
                for label in sorted({lab for _, lab in self.missed})},
            "latency": self.latency(),
        }
