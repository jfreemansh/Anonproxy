# Verification, Evaluation & Training

Anonproxy ships three layers of measurement — from a 1-second pre-engagement smoke check to a synthetic benchmark corpus and an offline real-engagement leak audit.

---

## 1. Pre-engagement smoke check (`anonproxy verify`)

```bash
python -m anonproxy verify                                       # active chain (default: regex + Ollama if running)
python -m anonproxy verify --profile acme-web                    # exact chain, model, and scope of a profile
python -m anonproxy verify --no-llm                              # regex floor only
python -m anonproxy verify --show-mappings                       # print anonymized output + original→surrogate table
ANONPROXY_DETECTORS=regex,ner python -m anonproxy verify         # test a specific chain
```

`verify` runs realistic `nmap`, `secretsdump`, `netexec`, config, and HTTP fixtures in a throwaway vault and reports **leaks** and **round-trip** failures (non-zero exit code on any real leak). It also runs:

- An **adversarial "repeat the context verbatim" probe** confirming no regex-layer secret appears upstream.
- A **tool-call payload probe** confirming Anthropic `tool_use` blocks and OpenAI `tool_calls[].function.arguments` echoed in history don't leak real values.

Secrets only a contextual model can catch are marked *needs-contextual* in regex-only mode. Check live detector status any time:

```bash
curl -s http://127.0.0.1:8099/anonproxy/health | python -m json.tool
# -> detectors[]: name, available, model/effective_model, detail
```

If a configured Ollama model isn't pulled, the Ollama detector falls back to an installed model and reports it in `health` and `verify`. If Ollama dies or times out mid-engagement, the next request re-checks reachability and flips `available: false` instead of staying silently green.

---

## 2. Labelled synthetic benchmark (`anonproxy.evalkit`)

To put exact numbers on a detector chain across thousands of pentest samples:

```bash
python -m anonproxy.evalkit generate --split eval --n 2000 --seed 7 --out eval.jsonl
python -m anonproxy.evalkit run --data eval.jsonl --chain regex --chain regex,ner --chain regex,ollama --show 15
```

The synthetic corpus covers pentest tool output, configs, notes, and chat prompts with exact span labels. The `eval` split uses names, hostname roles, and tool templates held out from `train`. The harness scores **first-sight** detection (without the vault's consistency rescan) and reports per-label recall, over-redaction rate, mangled tool/version/timestamp rate, top leaked values per label, and latency.

You can also score locally labelled real captures in the `secrets` JSONL format documented in `anonproxy/evalkit/harness.py` — keep real captures on your own machine.

---

## 3. Unlabelled real-data audit, locally (`anonproxy.evalkit.realworld`)

To test a chain on real engagement files without anything leaving your machine, point `realworld` at a folder or Burp export. It anonymizes each file, sends only anonymized text to a local Ollama model, restores the reply, and checks for leaks:

```bash
ollama pull llama3.1:8b                       # any model other than the one the ollama detector uses
python -m anonproxy.evalkit.realworld ~/engagements/acme/ burp-export.xml \
    --upstream-model llama3.1:8b \
    --chain regex,ner \
    --must-not-leak acme-terms.txt --audit-chain regex,ollama
```

Reads Burp "save items" XML, HAR files, `.docx`, `.pdf` (via `pdftotext`), and text files recursively (skipping binary files/bodies). Checks five things:

| Check | What it catches |
|---|---|
| `--must-not-leak FILE` | One term per line (client name, domains, hosts, people); any surviving occurrence is a leak. Check-only unless `--use-scope` is added. |
| Variant of a replaced value | `DC01` was replaced but `dc01` was left behind. |
| Piece of a replaced value | `acme.local` was replaced but `acme` still appears alone. |
| `--audit-chain CHAIN` | A second chain re-reads anonymized text; surviving hits are listed for review. |
| Round trip | Restored text equals the original and the model's answer has no leftover surrogates. |

Nothing leaves the machine: the Ollama endpoint (and optional `--proxy`, e.g. Burp at `http://127.0.0.1:8080`) must resolve to loopback or the run refuses to start, and proxy env vars are ignored. Use `--no-upstream` to run checks without a model, or `--compare-raw` to compare answer quality against raw input.

Outputs go to `~/.anonproxy/realtest/<timestamp>/`: `summary.txt` holds counts/types only (safe to share); `details/` contains real values (`--no-details` skips writing it).

---

## 4. Training your own `ner` model

The synthetic corpus generator in `anonproxy/evalkit/` also drives fine-tuning of the in-process ONNX `ner` detector. Full Colab notebooks, local GPU training commands, optional external dataset mixing, publishing `models-*` releases, and model/dataset attribution live in **[`training/README.md`](../training/README.md)**.

---

## 5. Test suite & round-trip benchmark

```bash
python3 -m pytest -q                    # 280+ tests across round-trip, streaming, proxy, audit, verify, detectors, vault, profiles, evalkit, ner, models, derived names, realworld
python3 scripts/benchmark_roundtrip.py  # naive str.replace vs tolerant restorer pass-rate table
```
