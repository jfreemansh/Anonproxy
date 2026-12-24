"""CLI: ``python -m anonproxy.evalkit generate|run`` (see package docstring)."""
from __future__ import annotations

import argparse
import json
import sys

from . import harness, synth


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m anonproxy.evalkit", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("generate", help="write a labelled synthetic corpus (JSONL)")
    g.add_argument("--split", choices=["train", "eval"], default="train")
    g.add_argument("--n", type=int, default=1000)
    g.add_argument("--seed", type=int, default=0)
    g.add_argument("--out", required=True)

    r = sub.add_parser("run", help="score one or more detector chains on a corpus")
    r.add_argument("--data", required=True, help="JSONL corpus (synthetic or hand-labelled)")
    r.add_argument("--chain", action="append", help="comma-separated backends; repeat to compare "
                   "(default: regex)")
    r.add_argument("--limit", type=int, help="score only the first N samples")
    r.add_argument("--ner-model", help="model directory for the 'ner' backend")
    r.add_argument("--ner-threshold", type=float, help="entity probability threshold for 'ner'")
    r.add_argument("--show", type=int, default=0, help="list the top N leaked / over-redacted values")
    r.add_argument("--json", help="also write the full reports to this file")
    r.add_argument("--min-context-recall", type=float, help="exit 1 if any chain is below this (0-1)")
    r.add_argument("--min-floor-recall", type=float, help="exit 1 if any chain is below this (0-1)")
    r.add_argument("--max-keep-mangled", type=float, help="exit 1 if any chain is above this (0-1)")

    a = p.parse_args(argv)

    if a.cmd == "generate":
        samples = synth.generate(a.n, a.split, a.seed)
        synth.write_jsonl(samples, a.out)
        spans = sum(len(s.spans) for s in samples)
        print(f"wrote {len(samples)} {a.split} samples ({spans} labelled spans) to {a.out}")
        return 0

    samples = harness.load_jsonl(a.data)
    reports, failed = [], False
    for chain in a.chain or ["regex"]:
        try:
            reports.append(harness.evaluate(
                samples, chain, limit=a.limit, ner_model=a.ner_model, ner_threshold=a.ner_threshold,
                progress=(lambda i, n, c=chain: print(f"  [{c}] {i}/{n}", file=sys.stderr))
                if sys.stderr.isatty() else None))
        except harness.ChainUnavailable as e:
            print(f"SKIPPED {chain}: {e}", file=sys.stderr)
            failed = True
    if reports:
        print(harness.format_reports(reports, show=a.show))
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump([r.to_json() for r in reports], fh, indent=2, ensure_ascii=False)
    for r in reports:
        if a.min_context_recall is not None and (r.context_recall or 0) < a.min_context_recall:
            print(f"FAIL {r.chain}: context recall below {a.min_context_recall}", file=sys.stderr)
            failed = True
        if a.min_floor_recall is not None and (r.floor_recall or 0) < a.min_floor_recall:
            print(f"FAIL {r.chain}: floor recall below {a.min_floor_recall}", file=sys.stderr)
            failed = True
        if a.max_keep_mangled is not None and (r.keep_mangled_rate or 0) > a.max_keep_mangled:
            print(f"FAIL {r.chain}: keep-mangled rate above {a.max_keep_mangled}", file=sys.stderr)
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
