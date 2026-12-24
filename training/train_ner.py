#!/usr/bin/env python3
"""
Fine-tune a small encoder as the contextual detector and export it for the
``ner`` backend (ONNX Runtime, no torch at inference time).

    python -m anonproxy.evalkit generate --split train --n 20000 --seed 1 --out train.jsonl
    python -m anonproxy.evalkit generate --split train --n 1000  --seed 2 --out dev.jsonl
    python training/train_ner.py --train train.jsonl --dev dev.jsonl --out pentest-ner

Output directory (what ``ANONPROXY_NER_MODEL`` points at):

    model.onnx        fp32 export
    model.int8.onnx   dynamically quantised copy (smaller, faster; check the
                      agreement figure printed at the end before trusting it)
    tokenizer.json    fast-tokenizer file read by the ``tokenizers`` library
    labels.json       class names, max token window, provenance
    hf/               the PyTorch checkpoint, for further fine-tuning

Train on SYNTHETIC data only. Real engagement data must never be uploaded to
Colab or any other hosted runtime, and a model trained on it would memorise it.

Needs: torch, transformers>=4.48, accelerate, onnx, onnxruntime.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import numpy as np
import torch
from transformers import (
    AutoConfig,
    AutoModelForTokenClassification,
    AutoTokenizer,
    DataCollatorForTokenClassification,
    Trainer,
    TrainingArguments,
)

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from anonproxy.detectors.ner_detector import decode_entities  # noqa: E402
from anonproxy.evalkit import CONTEXT_LABELS, load_jsonl  # noqa: E402


def bio_labels(entity_types) -> list[str]:
    out = ["O"]
    for t in entity_types:
        out += [f"B-{t}", f"I-{t}"]
    return out


def align(text: str, offsets, spans, label2id: dict[str, int]) -> list[int]:
    """Token labels from character spans. Special tokens get -100.

    A token belongs to a span if it overlaps it at all (after dropping the
    token's own leading whitespace, which SentencePiece-style tokenizers fold
    into the offset). The first token of each span is ``B-``, the rest ``I-``.
    Spans whose label is not being trained are plain text.
    """
    spans = [(s, e, lab) for s, e, lab in spans if f"B-{lab}" in label2id]
    out, j, opened = [], 0, -1
    for start, end in offsets:
        if end <= start:
            out.append(-100)
            continue
        while start < end and text[start].isspace():
            start += 1
        while j < len(spans) and spans[j][1] <= start:
            j += 1
        if j < len(spans) and spans[j][0] < end and start < spans[j][1]:
            prefix = "I" if opened == j else "B"
            opened = j
            out.append(label2id[f"{prefix}-{spans[j][2]}"])
        else:
            out.append(label2id["O"])
    return out


class Windows(torch.utils.data.Dataset):
    """Tokenised samples; texts longer than the window become overlapping windows."""

    def __init__(self, rows, tokenizer, label2id, max_length: int, stride: int = 64):
        self.items = []
        for row in rows:
            enc = tokenizer(row["text"], truncation=True, max_length=max_length, stride=stride,
                            return_overflowing_tokens=True, return_offsets_mapping=True)
            for ids, mask, offsets in zip(enc["input_ids"], enc["attention_mask"], enc["offset_mapping"], strict=False):
                self.items.append({"input_ids": ids, "attention_mask": mask,
                                   "labels": align(row["text"], offsets, row["spans"], label2id)})

    def __len__(self):
        return len(self.items)

    def __getitem__(self, i):
        return self.items[i]


def _entities(seq: list[str]) -> set[tuple[str, int, int]]:
    out, start, kind = set(), None, None
    for i, tag in enumerate([*seq, "O"]):
        prefix, _, t = tag.partition("-")
        if kind is not None and (prefix != "I" or t != kind):
            out.add((kind, start, i))
            start, kind = None, None
        if prefix in ("B", "I") and kind is None:
            start, kind = i, t
    return out


def make_metrics(labels: list[str]):
    def compute(eval_pred):
        logits, gold = eval_pred
        pred = np.argmax(logits, axis=-1)
        tp = fp = fn = 0
        for p_row, g_row in zip(pred, gold, strict=False):
            keep = g_row != -100
            p = _entities([labels[i] for i in p_row[keep]])
            g = _entities([labels[i] for i in g_row[keep]])
            tp += len(p & g)
            fp += len(p - g)
            fn += len(g - p)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        return {"precision": precision, "recall": recall, "f1": f1}
    return compute


class _LogitsOnly(torch.nn.Module):
    def __init__(self, model):
        super().__init__()
        self.model = model

    def forward(self, input_ids, attention_mask):
        return self.model(input_ids=input_ids, attention_mask=attention_mask).logits


def export_onnx(model, tokenizer, out: Path, labels: list[str], max_length: int, base_model: str,
                check_texts: list[str], quantize: bool = True) -> dict:
    """Export to ONNX, verify against PyTorch, optionally quantise. Returns a summary."""
    import onnxruntime as ort

    out.mkdir(parents=True, exist_ok=True)
    model = model.to("cpu").float().eval()
    sample = tokenizer("DC01 login as jnovak with Leto2025!", return_tensors="pt")
    args = (sample["input_ids"], sample["attention_mask"])
    kwargs = dict(
        input_names=["input_ids", "attention_mask"], output_names=["logits"], opset_version=17,
        dynamic_axes={"input_ids": {0: "batch", 1: "tokens"}, "attention_mask": {0: "batch", 1: "tokens"},
                      "logits": {0: "batch", 1: "tokens"}},
    )
    fp32 = out / "model.onnx"
    try:
        torch.onnx.export(_LogitsOnly(model), args, str(fp32), dynamo=False, **kwargs)
    except TypeError:   # older torch without the dynamo switch
        torch.onnx.export(_LogitsOnly(model), args, str(fp32), **kwargs)

    tokenizer.backend_tokenizer.save(str(out / "tokenizer.json"))
    (out / "labels.json").write_text(json.dumps(
        {"labels": labels, "max_length": max_length, "base_model": base_model}, indent=2))

    def run(path, enc):
        sess = ort.InferenceSession(str(path), providers=["CPUExecutionProvider"])
        feed = {"input_ids": enc["input_ids"].numpy(), "attention_mask": enc["attention_mask"].numpy()}
        return sess.run(None, feed)[0]

    encs = [tokenizer(t, return_tensors="pt", truncation=True, max_length=max_length) for t in check_texts]
    with torch.no_grad():
        ref = [model(**e).logits.numpy() for e in encs]
    got = [run(fp32, e) for e in encs]
    summary = {"fp32_mb": round(fp32.stat().st_size / 1e6, 1),
               "fp32_max_abs_diff": float(max(np.abs(a - b).max() for a, b in zip(ref, got, strict=False)))}

    if quantize:
        try:
            from onnxruntime.quantization import QuantType, quantize_dynamic
            int8 = out / "model.int8.onnx"
            quantize_dynamic(str(fp32), str(int8), weight_type=QuantType.QInt8, per_channel=True, reduce_range=True)
            q = [run(int8, e) for e in encs]
            same = sum(int((a.argmax(-1) == b.argmax(-1)).sum()) for a, b in zip(ref, q, strict=False))
            total = sum(a.shape[1] for a in ref)
            summary.update(int8_mb=round(int8.stat().st_size / 1e6, 1), int8_token_agreement=round(same / total, 4))
        except Exception as e:   # quantisation is optional; fp32 is already usable
            summary["int8_error"] = str(e)[:300]
    return summary


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--train", required=True, nargs="+", help="one or more JSONL files; they are concatenated")
    p.add_argument("--dev", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--base-model", default="jhu-clsp/mmBERT-small")
    p.add_argument("--labels", default=",".join(CONTEXT_LABELS), help="entity types to train (others are plain text)")
    p.add_argument("--epochs", type=float, default=3)
    p.add_argument("--lr", type=float, default=5e-5)
    p.add_argument("--batch-size", type=int, default=16)
    p.add_argument("--max-length", type=int, default=512)
    p.add_argument("--seed", type=int, default=13)
    p.add_argument("--no-quantize", action="store_true")
    a = p.parse_args(argv)

    out = Path(a.out)
    labels = bio_labels([x.strip().upper() for x in a.labels.split(",") if x.strip()])
    label2id = {lab: i for i, lab in enumerate(labels)}

    tokenizer = AutoTokenizer.from_pretrained(a.base_model)
    if not tokenizer.is_fast:
        raise SystemExit("a fast tokenizer (tokenizer.json) is required for character offsets")
    config = AutoConfig.from_pretrained(a.base_model, num_labels=len(labels),
                                        id2label=dict(enumerate(labels)), label2id=label2id)
    if hasattr(config, "reference_compile"):
        config.reference_compile = False   # ModernBERT: torch.compile breaks export and saves nothing here
    model = AutoModelForTokenClassification.from_pretrained(a.base_model, config=config)

    train_rows = [row for path in a.train for row in load_jsonl(path)]
    dev_rows = load_jsonl(a.dev)
    train = Windows(train_rows, tokenizer, label2id, a.max_length)
    dev = Windows(dev_rows, tokenizer, label2id, a.max_length)
    steps = int(len(train) / a.batch_size * a.epochs)
    print(f"train windows {len(train)}  dev windows {len(dev)}  labels {labels}  ~{steps} steps")

    trainer = Trainer(
        model=model,
        args=TrainingArguments(
            output_dir=str(out / "runs"), learning_rate=a.lr, per_device_train_batch_size=a.batch_size,
            per_device_eval_batch_size=a.batch_size * 2, num_train_epochs=a.epochs, weight_decay=0.01,
            warmup_steps=max(1, steps // 16), eval_strategy="epoch", save_strategy="no", logging_steps=50,
            report_to="none", fp16=torch.cuda.is_available(), seed=a.seed,
        ),
        train_dataset=train, eval_dataset=dev,
        data_collator=DataCollatorForTokenClassification(tokenizer),
        compute_metrics=make_metrics(labels),
    )
    trainer.train()
    metrics = trainer.evaluate()
    print("dev:", {k: round(v, 4) for k, v in metrics.items() if isinstance(v, float)})

    model.save_pretrained(out / "hf")
    tokenizer.save_pretrained(out / "hf")
    summary = export_onnx(model, tokenizer, out, labels, a.max_length, a.base_model,
                          [r["text"] for r in dev_rows[:32]], quantize=not a.no_quantize)

    # Round-trip the exported files through the same decoder the proxy uses.
    import onnxruntime as ort
    from tokenizers import Tokenizer
    tok = Tokenizer.from_file(str(out / "tokenizer.json"))
    sess = ort.InferenceSession(str(out / "model.onnx"), providers=["CPUExecutionProvider"])
    text = dev_rows[0]["text"][:1500]
    enc = tok.encode(text)
    ids = enc.ids[: a.max_length]
    logits = sess.run(None, {"input_ids": np.asarray([ids], dtype=np.int64),
                             "attention_mask": np.ones((1, len(ids)), dtype=np.int64)})[0][0]
    probs = np.exp(logits - logits.max(-1, keepdims=True))
    probs /= probs.sum(-1, keepdims=True)
    found = decode_entities(text, enc.offsets[: len(ids)], labels, probs)
    print("sample decode:", [(text[s:e], t) for s, e, t, _ in found][:12])

    (out / "metrics.json").write_text(json.dumps({"dev": metrics, "export": summary}, indent=2))
    print("export:", summary)
    print(f"done -> {out}  (ANONPROXY_DETECTORS=regex,ner ANONPROXY_NER_MODEL={out})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
