# Detection Backends & Coverage

Detection runs as a layered pipeline:

1. **Deterministic floor (`regex` + scope seed)** — always on, always first, and always wins type classification for structured data (so a hash is never mis-typed as an org name).
2. **Contextual backends** — configurable chain set by `ANONPROXY_DETECTORS` (`ner`, `ollama`, `gliner2`, `gliner`, `piiranha`, `openai-privacy-filter`, `anonymizer-slm`).
3. **Consistency rescan & name derivation** — anything caught once in an engagement is re-detected everywhere, and known person names automatically derive their account-name forms (`anonproxy/derive.py`).

`up`, `serve`, and `verify --profile` refuse to start when the chain names an unknown detector or when the in-process `ner` backend cannot load its packages or model — preventing silent fallback to regex-only (`ANONPROXY_ALLOW_DEGRADED=1` restores skip-and-warn). Other optional backends load on first use and warn if a dependency is missing; Ollama is re-checked per request.

---

## Backend comparison

| Backend | Catches | Cost / setup |
|---|---|---|
| `regex` *(always on)* | IPs, CIDRs, hashes, JWTs, cloud keys, MACs, FQDNs, emails, labelled creds, payment cards (Luhn), Bearer/Basic auth, SSNs, Windows domain accounts, profile paths, UNC servers, and **any cookie value in `Set-Cookie:`/`Cookie:` headers by structure** (including custom CMS session cookies). Resilient to URL-encoded delimiters (`%7C`, etc.) and literal backslash escapes (`\n`, `\r`, `\t`). | none — deterministic floor |
| `ner` *(recommended in-process)* | bare hostnames, org/project names, people, usernames, unlabelled credentials — fine-tuned encoder trained on the synthetic pentest corpus ([`training/README.md`](../training/README.md)); one forward pass per chunk, deterministic, no daemon | `anonproxy model fetch` downloads the published model (~640 MB). Packages are in `requirements.txt`; with pip: `pip install "anonproxy[ner]"` (ONNX Runtime, no torch) |
| `ollama` *(default)* | bare hostnames, org/project/person names, unlabelled creds in prose | local Ollama + a model (`--model`) |
| `gliner2` *(recommended for general PII)* | 42 PII types, best span-level F1 on SPY, <100 ms — fixed taxonomy has **no hostname or organization label**, so it does not replace `ner` or `ollama` for pentest redaction | `pip install "anonproxy[gliner2]"`, CPU-friendly |
| `openai-privacy-filter` | ~96–97% F1 PII (Apache-2.0, OpenAI) | `pip install "anonproxy[openai-pii]"` (torch) |
| `gliner` | zero-shot person/org/username/hostname/email — older urchade model, can request `hostname`/`organization` | `pip install "anonproxy[gliner]"`, CPU-friendly |
| `piiranha` | high-accuracy passwords/emails/usernames (6 languages) | `pip install "anonproxy[piiranha]"` (torch) |
| `anonymizer-slm` | purpose-built PII detect+replace (Eternis Qwen3 fine-tune) | import GGUF via `models/anonymizer-slm.Modelfile` |

All five transformer backends (`ner`, `gliner`, `gliner2`, `piiranha`, `openai-privacy-filter`) chunk large inputs internally — and `ner` recursively splits token-dense chunks (hex, base64) that still exceed its context window — bounding memory while scanning the entire input.

> **General PII vs. pentest infra:** `gliner2` tops the SPY PII benchmark and runs in-process, but its 42-label taxonomy does not cover bare hostnames or client/org names. Don't drop `ner` or `ollama` in favor of `gliner2` alone; stack them instead (e.g. `regex,ner,gliner2` or `regex,gliner2,ollama`). When pulling `openai/privacy-filter`, verify the exact org name — typosquats have appeared.
>
> **Web-app testing:** the regex floor covers payment cards, session cookies, Bearer/Basic auth, and SSNs deterministically. Names and addresses in request/response bodies require a contextual model. Always confirm on real traffic with `python -m anonproxy verify`.

---

## Example chains

```bash
# default, out of the box
ANONPROXY_DETECTORS=regex,ollama python -m anonproxy serve

# in-process trained pentest model (no Ollama daemon; run `anonproxy model fetch` once)
ANONPROXY_DETECTORS=regex,ner python -m anonproxy serve

# recommended with Ollama: fast general-PII coverage (gliner2) + hostnames/orgs/names (ollama)
ANONPROXY_DETECTORS=regex,gliner2,ollama python -m anonproxy serve

# no external service at all — zero-shot gliner covers hostname/org itself
ANONPROXY_DETECTORS=regex,gliner,gliner2 python -m anonproxy serve

# stack several — order is declaration order; regex always wins for structured types
ANONPROXY_DETECTORS=regex,piiranha,ollama python -m anonproxy serve
```

`python -m anonproxy verify` prints the active chain and confirms coverage.

---

## Hostnames & the scope seed

The regex floor catches **fully-qualified** hostnames (`dc01.acme.local`, `shop.acme.com`, `portal.acme.dev`) via a broad TLD list. It deliberately does **not** guess **bare** hostnames (`DC01`, `WEB-PRD-03`) — there is no safe regex separating them from ordinary words.

Two ways to cover bare names:

1. **Scope seed (recommended, deterministic).** List your engagement scope and every occurrence is anonymized with no model required:

   ```bash
   # inline
   python -m anonproxy serve --engagement acme-2026 \
     --scope "acme.com,portal.acme.com,DC01,WEB-PRD-03,Acme Corp"

   # or a file (one term per line, optional value=TYPE)
   python -m anonproxy serve --scope-file acme-2026-scope.txt
   ```

   The wizard writes a starter `<engagement>-scope.txt` and wires it into `.env`. The `--scope` and `--scope-file` flags work on `serve`, `verify`, and `anon`, or via `ANONPROXY_SCOPE` / `ANONPROXY_SCOPE_FILE`. Scope terms run as part of the floor, match whole tokens only (so `acme` won't touch `acmespeak`), and get consistent, reversible surrogates.

2. **A contextual backend** (`ner`, `ollama`, or `gliner` — not `gliner2`, which doesn't request hostname/org labels) infers hostnames and org names it wasn't told about.

> **Very short bare names (`db`, `sql`, `dc1`):** a contextual single token under 4 characters is dropped as probable noise, except that the calibrated `ner` backend keeps 3-character hits (`Jan`, `Eva`, `FS1`) at or above `ANONPROXY_CONTEXTUAL_TRUST` (`0.9`). Put short names on the scope list (always caught) or lower `ANONPROXY_CONTEXTUAL_MIN_LEN`.

Use both: seed what you know, let the contextual model catch the rest.

---

## Name derivation & Windows paths

The deterministic layer follows entities across their other spellings within the same engagement:

- **Person → usernames (`anonproxy/derive.py`):** once a person's name is known, account names built from it (`Zuzana Taylor` → `zuzana_taylor`, `ztaylor`, `taylorz`, `zuzana.t`, diacritics folded, trailing digits, `adm_` tags) are replaced too. Disable with `ANONPROXY_DERIVE_USERNAMES=0`.
- **Domain accounts:** `ACME\jsmith` splits into domain + account so `jsmith` keeps the same surrogate with or without the domain prefix (generic accounts like `ACME\backup` stay one value so the word "backup" is not replaced globally).
- **Windows paths:** profile paths extract the account (`C:\Users\jnovak\...`), UNC paths extract the server while keeping the share (`\\FS01\share`), and registry hives and ordinary paths are left untouched.

---

## Techniques, linkability & prior art

| Technique | In Anonproxy |
|---|---|
| Format-preserving masking | ✅ surrogates are valid instances of their type (RFC 5737 IPs, same-length hex hashes, Luhn-valid cards, `AKIA` prefix) |
| Pseudonymization via consistent keyed-hash substitution | ✅ HMAC keyed on the engagement id + SQLite vault |
| Tolerant, streaming-safe restoration | ✅ recovers surrogates even after markdown wrapping, case changes, or chunk splits |
| Generalization (ranges) / nulling (redaction) | ➖ not applicable to pentest infra data |
| Synthetic data generation | ➖ surrogates are synthetic but structure-faithful |

**Linkability:** consistent surrogates keep model reasoning coherent across turns, but theoretically allow an upstream provider to correlate requests within an engagement. If you need stronger unlinkability, rotate `ENGAGEMENT_ID` per session — reversibility still works, only the surrogate values change.

Inspired by [DontFeedTheAI](https://github.com/zeroc00I/DontFeedTheAI) and informed by:

- Fastino, [*GLiNER2-PII*](https://huggingface.co/fastino/gliner2-privacy-filter-PII-multi)
- OpenAI, [*Privacy Filter*](https://huggingface.co/openai/privacy-filter)
- Eternis, [*Anonymizer SLM series*](https://huggingface.co/blog/pratyushrt/anonymizerslm)
- Red-Gate Simple Talk, [*How to anonymize PII in LLM pipelines*](https://www.red-gate.com/simple-talk/data-security-privacy-compliance/how-to-anonymize-pii-in-llm-pipelines-5-key-techniques-explained/)
- [GLiNER](https://huggingface.co/urchade/gliner_multi_pii-v1) and [Piiranha](https://huggingface.co/iiiorg/piiranha-v1-detect-personal-information)
