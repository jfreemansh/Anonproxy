#!/usr/bin/env python3
"""
Optional: pull a slice of a public PII corpus into the evalkit JSONL format so
it can be mixed into training (people, user names, passwords and company names
in ordinary documents — the synthetic corpus is all pentest output).

    python training/convert_external.py --dataset nvidia/Nemotron-PII --n 8000 --out data/extra.jsonl
    python training/train_ner.py --train data/train.jsonl data/extra.jsonl --dev data/dev.jsonl --out pentest-ner

Supported record layouts (picked automatically):
  * NVIDIA Nemotron-PII        text + spans          CC BY 4.0, English; has user_name, password, company_name
  * ai4privacy pii-masking-*   source_text + privacy_mask   licence differs per release; the "open" sets
                               have names only — no user name, password or company label

From a file you already have:  --jsonl path/to/records.jsonl

Before you use it:
  * read the dataset's licence and give the attribution it asks for;
  * look at the label table this script prints. Anything mapped to "plain text"
    is taught to the model as not sensitive;
  * compare the model with and without the extra data in the harness.

Needs the `datasets` package (and `huggingface-cli login` if the dataset is gated).
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from anonproxy.evalkit.external import convert  # noqa: E402


def _rows(a):
    if a.jsonl:
        with open(a.jsonl, encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    yield json.loads(line)
        return
    from datasets import load_dataset
    ds = load_dataset(a.dataset, split=a.split, streaming=True)
    yield from ds.shuffle(seed=a.seed, buffer_size=20000)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dataset", default="nvidia/Nemotron-PII")
    p.add_argument("--split", default="train")
    p.add_argument("--jsonl", help="read records from a local JSONL file instead of the Hub")
    p.add_argument("--n", type=int, default=8000, help="records to keep")
    p.add_argument("--lang", default="", help="language codes to keep, for corpora with a language field")
    p.add_argument("--max-chars", type=int, default=2000)
    p.add_argument("--seed", type=int, default=13)
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)

    langs = {x.strip().lower() for x in a.lang.split(",") if x.strip()}
    stats, kept, read, bad = Counter(), 0, 0, 0
    with open(a.out, "w", encoding="utf-8") as out:
        for row in _rows(a):
            read += 1
            if langs and "language" in row and str(row["language"]).lower() not in langs:
                continue
            row_stats: Counter = Counter()
            rec = convert(row, read, row_stats)
            if rec is None or len(rec["text"]) > a.max_chars:
                bad += rec is None
                continue
            stats.update(row_stats)
            out.write(json.dumps(rec, ensure_ascii=False) + "\n")
            kept += 1
            if kept <= 3:     # eyeball check: do the offsets cut out whole values?
                shown = [(rec["text"][sp["start"]:sp["end"]], sp["label"]) for sp in rec["spans"][:6]]
                print(f"sample {kept}: {shown}")
            if kept >= a.n:
                break
    print(f"read {read}, kept {kept}, dropped as unusable {bad} -> {a.out}")
    print("source label -> ours (span counts):")
    for key, n in sorted(stats.items(), key=lambda kv: (-kv[1], kv[0])):
        print(f"  {n:>7}  {key}")
    if kept == 0:
        print("nothing kept: check --lang, --split and that the record layout is a supported one", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
