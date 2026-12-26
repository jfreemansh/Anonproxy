# Training the in-process contextual detector

The `ner` backend replaces the Ollama call with a small fine-tuned encoder run by ONNX Runtime
(`ANONPROXY_DETECTORS=regex,ner`). This directory holds what produces that model.

| File | What it does |
|---|---|
| `pentest_ner_colab.ipynb` | End to end on a Colab T4: generate corpus, baseline, fine-tune, export, score, download |
| `pentest_ner_ab_colab.ipynb` | Unattended run: trains `pentest-ner-normal` (and, with `TRAIN_PII = True`, `pentest-ner-pii` with Nemotron-PII for comparison), scores on held-out samples, saves to a new timestamped Drive folder, downloads a zip and releases the runtime |
| `train_ner.py` | The fine-tune + ONNX export script the notebook calls; runs anywhere with torch |
| `convert_external.py` | Optional: converts a slice of a public PII corpus (NVIDIA Nemotron-PII by default, or an ai4privacy set) to the same JSONL format so it can be mixed into training (`USE_EXTERNAL` in the notebook, off by default). Read the dataset licence and the label table it prints first |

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

## Use and publish the model

A training run leaves a folder (and zip) holding `model.onnx`, `model.int8.onnx`, `tokenizer.json`,
`labels.json` and `metrics.json`. On the machine that will use it:

```bash
python -m anonproxy model install <zip or folder>       # copies it to ~/.anonproxy/models/ and makes it the default
python -m anonproxy.evalkit run --data eval.jsonl --chain regex --chain regex,ner
python -m anonproxy profile set <profile> --detectors regex,ner
```

`model.onnx` (full precision) is used when both files are present: it misses less and takes about twice
the time. Point a profile's `ner_model` at `model.int8.onnx` for the faster one.

To give the model to everyone else, attach the zip to a GitHub release whose tag starts with `models-`
(the files are too large for the repository itself). `anonproxy model fetch` and the menu bar's
*Download trained model* take the newest such release and verify the download against the SHA-256 GitHub
records for it:

```bash
gh release create models-v2 <model zip> --title "pentest-ner models" --notes "trained on synthetic data"
```

Upload one zip per release, or name the synthetic-only one `...normal...`; keep the attribution below in
the release notes.

## Rules

- **Synthetic data only for training.** Never upload engagement data to a hosted runtime.
- **Real data is for local evaluation.** `python -m anonproxy.evalkit.realworld <folder or Burp export>`
  runs your own captures through a chain and a local Ollama model without labels (see
  [`docs/evaluation.md`](../docs/evaluation.md#3-unlabelled-real-data-audit-locally-anonproxyevalkitrealworld)). For exact scores, label a capture on your own machine in the `secrets` format (see
  `anonproxy/evalkit/harness.py`) and run the harness on it there. Share only the counts.
- **Extend the generator, not the model.** When the harness shows a leak on real output, add a template for
  that tool to `anonproxy/evalkit/synth.py` and retrain. Keep a few templates `heldout=True` so the eval
  split still measures generalisation.

## Data and model attribution

A trained model is built from other people's work. If you publish the model, or the converted training
data, keep the credits below with it (for example in the model card). Nothing here is needed for a model
you only use yourself.

**Base model — always applies**

- [mmBERT-small](https://huggingface.co/jhu-clsp/mmBERT-small) by the Johns Hopkins University Center for
  Language and Speech Processing, MIT licence. Keep the MIT notice from the model card when redistributing.
  The authors ask that work using mmBERT cites:

  ```bibtex
  @misc{marone2025mmbertmodernmultilingualencoder,
        title={mmBERT: A Modern Multilingual Encoder with Annealed Language Learning},
        author={Marc Marone and Orion Weller and William Fleshman and Eugene Yang and Dawn Lawrie and Benjamin Van Durme},
        year={2025},
        eprint={2509.06888},
        archivePrefix={arXiv},
        primaryClass={cs.CL},
        url={https://arxiv.org/abs/2509.06888},
  }
  ```
- If you change `BASE_MODEL`, replace this entry with that model's licence and credit.

**Extra training data — only if you trained with `USE_EXTERNAL = True`**

- [Nemotron-PII](https://huggingface.co/datasets/nvidia/Nemotron-PII) by NVIDIA, licensed under
  [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/legalcode).
  Changes made: a random slice was taken; its labels were mapped onto PERSON, USERNAME, CREDENTIAL and
  ORGANIZATION (first and last name merged into one span) and all other labels were dropped; the result was
  mixed with the synthetic pentest corpus.
- If you used an ai4privacy set instead (for example
  [pii-masking-openpii-1m](https://huggingface.co/datasets/ai4privacy/pii-masking-openpii-1m), CC BY 4.0):
  credit "Ai4Privacy / Ai Suisse SA", link the dataset, and state the same kind of changes.

**Synthetic corpus**

- Generated by [`anonproxy/evalkit/synth.py`](../anonproxy/evalkit/synth.py); it contains no client data and no third-party text. A model
  or dataset derived from this repository is covered by the repository's own licence (see [`LICENSE`](../LICENSE)).

Check each dataset and model card for its current licence before publishing; they can change.
