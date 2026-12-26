# Anonproxy

[![CI](https://github.com/jfreemansh/Anonproxy/actions/workflows/ci.yml/badge.svg)](https://github.com/jfreemansh/Anonproxy/actions/workflows/ci.yml)
[![License: MITNC-1.1](https://img.shields.io/badge/License-MITNC--1.1-red.svg)](https://github.com/jfreemansh/Anonproxy/blob/main/LICENSE)

**A reversible anonymization layer for sending pentest data to LLMs — built to be
more reliable than match/replace.**

Anonproxy sits between your tools (Claude Code, OpenAI-compatible SDKs, Gemini,
Burp Suite, MCP servers) and the LLM API. It replaces IPs, hostnames,
credentials, hashes, tokens, org names, and PII with realistic surrogates
*before* anything leaves your machine, and restores the real values in the
reply. The cloud AI never sees real client data; you never see the fakes.

Inspired by [`DontFeedTheAI`](https://github.com/zeroc00I/DontFeedTheAI) and
focused on the part that routinely broke: **the round trip**.

> **New here? Read [QUICKSTART.md](https://github.com/jfreemansh/Anonproxy/blob/main/QUICKSTART.md) first** — three steps, no jargon.

---

## Architecture

```
            real data                      surrogates only
 client  ───────────────▶  Anonproxy  ───────────────────▶  LLM API
 (Claude Code /            (engine +                         (Anthropic /
  OpenAI / Gemini / Burp)   proxy)    ◀───────────────────   OpenAI / Gemini)
                              ▲          response w/ surrogates
                              │ restored (tolerant, streaming)
                              ▼
                    per-engagement vault (SQLite, optional AES-GCM)
```

One engine, three front ends:

- **Library** — `from anonproxy import Engine`
- **Proxy** — `python -m anonproxy serve` (Anthropic, OpenAI + Responses API, Gemini; listens on `127.0.0.1:8099`, off Burp's `8080`)
- **Burp extension** — [`burp/`](https://github.com/jfreemansh/Anonproxy/blob/main/burp/README.md) shares the same vault and tolerant restorer

---

## Why it works reliably

Naive exact-substring restore breaks whenever a model uppercases a surrogate,
wraps part of it in markdown, swaps a hyphen, or splits it across streaming
chunks (**78%** vs. **100%** in `python3 scripts/benchmark_roundtrip.py`).

- **Tolerant, streaming-safe restoration** — matches surrogates through case changes, inline markdown, unicode hyphens, and SSE chunk boundaries (`anonproxy/restorer.py`, `anonproxy/proxy/streaming.py`).
- **Consistent, format-preserving surrogates** — deterministic HMAC per engagement + SQLite vault (RFC 5737 IPs, same-length hex hashes, Luhn-valid cards, `AKIA` prefixes), with optional AES-GCM encryption at rest.
- **Layered detection** — deterministic regex floor + scope seed + pluggable contextual backends (`ner` in-process ONNX model, Ollama, GLiNER2, Piiranha, OpenAI Privacy Filter) + consistency rescan + automatic username derivation from person names (`anonproxy/derive.py`).
- **Fail-closed startup & live audit** — refuses to start if a configured detector cannot load (`ANONPROXY_ALLOW_DEGRADED=1` overrides); inspect every swap live at `http://127.0.0.1:8099/audit`.

---

## Quick start (all local)

### A. macOS app (recommended)

Grab **`Anonbar-macos-arm64.zip`** (Apple Silicon) or
**`Anonbar-macos-intel.zip`** (Intel) from [Releases](https://github.com/jfreemansh/Anonproxy/releases), unzip,
drag **Anonbar.app** to Applications, and open it (unsigned: right-click →
*Open*, or `xattr -cr /Applications/Anonbar.app`). Python and all dependencies
are embedded — nothing to install.

```
🛡️ menu ▸ Engagements ▸ ＋ New engagement…          name it, add scope terms
🛡️ menu ▸ Detection ▸ Download trained model        one-time (~640 MB, optional, v0.4.1+)
🛡️ menu ▸ Detection ▸ Trained model (regex + ner)   or pick Ollama / regex only
🛡️ menu ▸ Start  →  Copy client env                 paste into your shell
🛡️ menu ▸ Export & archive vault…                   at close-out: CSV+JSON, vault wiped
```

### B. CLI / guided wizard (macOS, Linux, Windows — Python 3.10+)

```bash
pip install "anonproxy[ner]"           # or: pip install anonproxy  /  pip install -r requirements.txt
anonproxy wizard                       # guided setup: scope, trained model or Ollama, .env
```

Or run directly with the in-process trained model (no Ollama daemon needed):

```bash
anonproxy model fetch                  # one-time (~640 MB, SHA-256 verified from GitHub Releases)
ANONPROXY_DETECTORS=regex,ner anonproxy serve --engagement acme-2026
```

### C. Docker

```bash
# Bundled Ollama stack
ENGAGEMENT_ID=acme-2026 docker compose up -d
docker compose exec ollama ollama pull qwen3:4b     # one-time

# Trained NER model only (no Ollama container; run `anonproxy model fetch` on host once)
ENGAGEMENT_ID=acme-2026 docker compose -f docker-compose.yml -f docker-compose.ner.yml up -d --build
```

### Point your client at Anonproxy

```bash
# Claude Code
export ANTHROPIC_BASE_URL=http://127.0.0.1:8099
claude

# OpenAI SDK / OpenRouter:  base_url = "http://127.0.0.1:8099/v1"
# Gemini REST API:          http://127.0.0.1:8099/v1beta/...
```

---

## Documentation

| Guide | What's inside |
|---|---|
| [QUICKSTART.md](https://github.com/jfreemansh/Anonproxy/blob/main/QUICKSTART.md) | 3-step no-jargon setup for the terminal CLI |
| [docs/detection.md](https://github.com/jfreemansh/Anonproxy/blob/main/docs/detection.md) | All 8 detection backends, example chains, scope seed, derived usernames, techniques & linkability |
| [docs/configuration.md](https://github.com/jfreemansh/Anonproxy/blob/main/docs/configuration.md) | Full environment variable reference, engagement profiles (`scripts/anon`), `model` CLI, encrypted vaults, `/audit`, building `Anonbar.app` |
| [docs/integrations.md](https://github.com/jfreemansh/Anonproxy/blob/main/docs/integrations.md) | Claude Code, OpenAI / Responses API, Google Gemini, Burp Suite, MCP stdio wrapper (`anonproxy mcp`), Docker Compose details |
| [docs/evaluation.md](https://github.com/jfreemansh/Anonproxy/blob/main/docs/evaluation.md) | `anonproxy verify`, synthetic benchmark (`anonproxy.evalkit`), local unlabelled real-data audit (`anonproxy.evalkit.realworld`), test suite |
| [training/README.md](https://github.com/jfreemansh/Anonproxy/blob/main/training/README.md) | Fine-tuning and exporting the in-process ONNX `ner` model (Colab notebooks + local GPU), publishing `models-*` releases, data/model attribution |
| [burp/README.md](https://github.com/jfreemansh/Anonproxy/blob/main/burp/README.md) | Building, loading, and using the Burp Suite extension |
| [THREAT-MODEL.md](https://github.com/jfreemansh/Anonproxy/blob/main/THREAT-MODEL.md) | Assets, trust boundaries, and residual risks |
| [SECURITY.md](https://github.com/jfreemansh/Anonproxy/blob/main/SECURITY.md) | Reporting security issues |

---

## Scope & limits

This is a **risk-reduction layer, not a privacy guarantee**. It does not defend
against query-pattern correlation, prompt injection in tool output, or local
host compromise. It only anonymizes text (screenshots and binary attachments
bypass it) and assumes a single proxy worker process. Always verify coverage
with `anonproxy verify` and `/audit`, and follow your NDA and engagement rules.

## Releases & CI

CI runs `ruff`, the full `pytest` suite (`280+` tests), and the Burp Gradle
build on every push and PR. Pushing a `vX.Y.Z` tag builds and publishes
`Anonbar-macos-arm64.zip`, `Anonbar-macos-intel.zip`, and `anonproxy-burp.jar`
to [Releases](https://github.com/jfreemansh/Anonproxy/releases) and publishes sdist + wheel to
[PyPI](https://pypi.org/project/anonproxy/).

## License

[MIT + No Capture License (`MITNC-1.1`)](https://github.com/jfreemansh/Anonproxy/blob/main/LICENSE) (`LicenseRef-MITNC-1.1`) — permissive MIT-style terms for everyone except Excluded Parties (AI labs practicing asymmetric research restriction or VIP gating). Source-available; see [`LICENSE`](https://github.com/jfreemansh/Anonproxy/blob/main/LICENSE) for full terms.
