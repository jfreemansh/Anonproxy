# Training the in-process contextual detector

The `ner` backend replaces the Ollama call with a small fine-tuned encoder run by ONNX Runtime
(`ANONPROXY_DETECTORS=regex,ner`). This directory holds what produces that model.

| File | What it does |
|---|---|
| `pentest_ner_colab.ipynb` | End to end on a Colab T4: generate corpus, baseline, fine-tune, export, score, download |
| `train_ner.py` | The fine-tune + ONNX export script the notebook calls; runs anywhere with torch |
| `convert_ai4privacy.py` | Optional: converts a slice of an ai4privacy PII corpus to the same JSONL format so it can be mixed into training (`USE_AI4PRIVACY` in the notebook, off by default). Read the dataset licence and the label table it prints first |

The corpus generator and the scoring harness live in the package (`anonproxy/evalkit/`) because they
are also the regression gate in `tests/test_evalkit.py`.

## Measure first

```bash
python -m anonproxy.evalkit generate --split eval --n 2000 --seed 7 --out eval.jsonl
python -m anonproxy.evalkit run --data eval.jsonl --chain regex --chain regex,ollama --show 15
```

Any chain accepted by `ANONPROXY_DETECTORS` works (`regex,gliner`, `regex,gliner2`, ...). A backend that
cannot run is reported as skipped, never silently scored as regex-only.

## Train

Open the notebook in Colab (after pushing this branch):
<https://colab.research.google.com/github/jfreemansh/Anonproxy/blob/main/training/pentest_ner_colab.ipynb>

or locally with a GPU:

```bash
pip install -e ".[ner]" torch "transformers>=4.48" accelerate onnx onnxscript
python -m anonproxy.evalkit generate --split train --n 20000 --seed 1 --out train.jsonl
python -m anonproxy.evalkit generate --split train --n 1000  --seed 2 --out dev.jsonl
python training/train_ner.py --train train.jsonl --dev dev.jsonl --out pentest-ner
```

## Rules

- **Synthetic data only for training.** Never upload engagement data to a hosted runtime.
- **Real data is for local evaluation.** Label a capture on your own machine in the `secrets` format
  (see `anonproxy/evalkit/harness.py`) and run the harness on it there.
- **Extend the generator, not the model.** When the harness shows a leak on real output, add a template for
  that tool to `anonproxy/evalkit/synth.py` and retrain. Keep a few templates `heldout=True` so the eval
  split still measures generalisation.
