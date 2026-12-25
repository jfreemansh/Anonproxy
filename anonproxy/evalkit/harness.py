"""
Run detector chains over a labelled corpus and compare them.

Each sample is scored on *first sight*: ``Engine.detect`` is used, which never
writes the vault, so one sample's findings cannot rescue another's through the
consistency rescan. That is the honest number for a detector — in a real
engagement the rescan only helps after a value has been caught once.

Corpus format (JSONL, one object per line):

    {"text": "...", "spans": [{"start": 0, "end": 4, "label": "HOSTNAME"}],
     "keep": [{"start": 10, "end": 14}]}

For hand-labelled real data it is easier to list the strings; every bounded
occurrence is then expected to be replaced:

    {"text": "...", "secrets": [{"text": "DC01", "label": "HOSTNAME"}]}

Real engagement data must stay on your machine: label it locally and never
upload it anywhere to train on.
"""
from __future__ import annotations

import json
import time

from ..config import Settings
from ..engine import Engine, replacement_pattern
from .metrics import Report, score_sample
from .synth import CONTEXT_LABELS, FLOOR_LABELS


class ChainUnavailable(RuntimeError):
    """A named backend is not usable — scoring would silently be regex-only."""


def load_jsonl(path: str) -> list[dict]:
    out = []
    with open(path, encoding="utf-8") as fh:
        for n, line in enumerate(fh, 1):
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            text = row["text"]
            spans = [(int(s["start"]), int(s["end"]), str(s["label"]).upper()) for s in row.get("spans", [])]
            for sec in row.get("secrets", []):
                value = sec["text"]
                if not value:
                    continue
                for m in replacement_pattern([value]).finditer(text):
                    spans.append((m.start(), m.end(), str(sec.get("label", "OTHER")).upper()))
            for s, e, _ in spans:
                if not 0 <= s < e <= len(text):
                    raise ValueError(f"{path}:{n}: span ({s}, {e}) is outside the text")
            out.append({
                "id": row.get("id", f"{n}"), "template": row.get("template", ""),
                "heldout": bool(row.get("heldout", False)), "text": text, "spans": sorted(spans),
                "keep": [(int(k["start"]), int(k["end"])) for k in row.get("keep", [])],
            })
    return out


def build_engine(chain: str, ner_model: str | None = None, ner_threshold: float | None = None) -> Engine:
    """A throwaway in-memory engine for ``chain`` (comma-separated backends).

    The engagement scope seed is cleared so a scope list in your environment
    cannot flatter the numbers. Raises ``ChainUnavailable`` if a named backend
    cannot run.
    """
    s = Settings()
    s.ephemeral = True
    s.engagement_id = "__eval__"
    s.scope_terms, s.scope_file = [], ""
    s.detectors = [x.strip() for x in chain.split(",") if x.strip()]
    if ner_model:
        s.ner_model = ner_model
    if ner_threshold is not None:
        s.ner_threshold = ner_threshold
    engine = Engine(settings=s)
    # build_detectors() drops unknown or unbuildable backends with a warning;
    # here that must be an error, or the chain would quietly score as less.
    wanted = {"regex", *(n.lower() for n in s.detectors)}
    if len(engine.detectors) != len(wanted):
        have = ", ".join(d.name for d in engine.detectors)
        raise ChainUnavailable(f"chain {chain!r} built only: {have}")
    for det in engine.detectors:
        if not det.available():
            raise ChainUnavailable(f"backend {det.name!r} is not available: {det.status().get('detail', '')}")
    return engine


def evaluate(samples: list[dict], chain: str, *, engine: Engine | None = None, limit: int | None = None,
             ner_model: str | None = None, ner_threshold: float | None = None, progress=None) -> Report:
    engine = engine or build_engine(chain, ner_model=ner_model, ner_threshold=ner_threshold)
    report = Report(chain=chain)
    rows = samples[:limit] if limit else samples
    for i, row in enumerate(rows):
        t0 = time.perf_counter()
        entities = engine.detect(row["text"], contextual=True)
        ms = (time.perf_counter() - t0) * 1000
        report.add(score_sample(row["text"], row["spans"], row["keep"], entities),
                   heldout=row["heldout"], ms=ms, chars=len(row["text"]))
        if progress and (i + 1) % 200 == 0:
            progress(i + 1, len(rows))
    failures = engine.detector_failures()
    if failures:
        raise ChainUnavailable(f"backend errors during the run: {failures}")
    return report


def _pct(x: float | None) -> str:
    return "   n/a" if x is None else f"{100 * x:5.1f}%"


def format_reports(reports: list[Report], show: int = 0, details: bool = True) -> str:
    """Comparison table, then (with ``details``) per-label recall for each chain."""
    lines = []
    w = max([len(r.chain) for r in reports] + [5])
    lines.append(f"{'chain':<{w}}  context  floor   held-out  leaky    over-    keep     ms/     chars/s")
    lines.append(f"{'':<{w}}  recall   recall  recall    samples  redact   mangled  sample")
    lines.append("-" * (w + 73))
    for r in reports:
        lat = r.latency()
        lines.append(
            f"{r.chain:<{w}}  {_pct(r.context_recall)}  {_pct(r.floor_recall)}  {_pct(r._recall(r.heldout))}   "
            f"{r.leaky_samples:>4}/{r.samples:<4} {_pct(r.over_rate)}  {_pct(r.keep_mangled_rate)}  "
            f"{lat['mean_ms']:7.1f}  {lat['chars_per_s']:8.0f}")
    lines.append("")
    lines.append("context recall = HOSTNAME/ORGANIZATION/PERSON/USERNAME/CREDENTIAL spans fully replaced")
    lines.append("floor recall   = structured types the regex floor owns (IP, domain, hash, email, MAC, token)")
    lines.append("held-out       = context recall on templates the training split never contains")
    lines.append("over-redact    = share of replacements that touched nothing labelled sensitive")
    lines.append("keep mangled   = tool names / versions / CVE ids / timestamps that were replaced")
    for r in reports if details else []:
        lines.append("")
        lines.append(f"[{r.chain}] recall by label")
        known = (*CONTEXT_LABELS, *FLOOR_LABELS)
        for label in (*known, *sorted(set(r.by_label) - set(known))):
            c = r.by_label.get(label)
            if not c:
                continue
            total = c["caught"] + c["partial"] + c["missed"]
            lines.append(f"  {label:<14} {_pct(r._recall(c))}  caught {c['caught']:>5}  partial {c['partial']:>4}  "
                         f"missed {c['missed']:>5}  of {total}")
        if show:
            # per label, so one noisy label cannot hide what leaks in the others
            for label in (*known, *sorted(set(r.by_label) - set(known))):
                top = [(v, n) for (v, lab), n in r.missed.most_common() if lab == label][:show]
                if top:
                    lines.append(f"  leaked {label}: " + ", ".join(f"{v!r} x{n}" for v, n in top))
            if r.over:
                lines.append("  top over-redacted: " + ", ".join(f"{v!r} x{n}" for v, n in r.over.most_common(show)))
            if r.keep_mangled:
                lines.append("  top mangled keeps: " + ", ".join(
                    f"{v!r} x{n}" for v, n in r.keep_mangled.most_common(show)))
    return "\n".join(lines)
