# Configuration, Profiles & Vaults

Everything runs locally with per-engagement vault isolation. Configuration can be set through environment variables, a `.env` file, CLI flags, JSON engagement profiles, or the macOS menu-bar app.

---

## Environment variables

| Variable | Default | Description |
|---|---|---|
| `ENGAGEMENT_ID` | `default` | **Change per client.** Isolates the vault. |
| `ANONPROXY_VAULT_DIR` | `~/.anonproxy/vaults` | Directory holding per-engagement SQLite vaults. |
| `ANONPROXY_SCOPE` | *(empty)* | Comma list of client domains/hostnames/orgs always anonymized. |
| `ANONPROXY_SCOPE_FILE` | *(empty)* | File of scope terms (one per line, optional `value=TYPE`). |
| `ANONPROXY_CONTEXTUAL_MIN_LEN` | `4` | Contextual single-token findings shorter than this are dropped as noise (`db`, `sql`). Scope terms and regex matches bypass it. |
| `ANONPROXY_CONTEXTUAL_TRUST` | `0.9` | Confidence floor at which a calibrated backend (`ner`) keeps 3-character findings (`Jan`, `Eva`, `FS1`) even when `ANONPROXY_CONTEXTUAL_MIN_LEN` is higher. |
| `ANONPROXY_DERIVE_USERNAMES` | `1` | Derive account names (`first.last`, `flast`, `lastf`, etc.) from known person names. Set `0` to turn off. |
| `ANONPROXY_DETECTORS` | `regex,ollama` | Backend chain (see [detection.md](detection.md)). |
| `LLM_ENABLED` | `true` | `false` = drop the Ollama backend. |
| `OLLAMA_HOST` | `http://localhost:11434` | Ollama endpoint. |
| `OLLAMA_MODEL` | `qwen3:4b` | Local Ollama detection model (`--model`). |
| `GLINER_MODEL` | `urchade/gliner_multi_pii-v1` | GLiNER model (if enabled). |
| `GLINER2_MODEL` | `fastino/gliner2-privacy-filter-PII-multi` | GLiNER2 model (if enabled). |
| `PIIRANHA_MODEL` | `iiiorg/piiranha-v1-detect-personal-information` | Piiranha model (if enabled). |
| `OPENAI_PII_MODEL` | `openai/privacy-filter` | OpenAI Privacy Filter model (if enabled). |
| `ANONYMIZER_SLM_MODEL` | `anonymizer-slm` | Ollama name of the imported Anonymizer SLM. |
| `ANONPROXY_NER_MODEL` | *(unset)* | Model for the `ner` backend: installed model name, folder, or specific `.onnx` file. Unset = default model installed via `anonproxy model fetch`/`install`. Profile `ner_model` overrides it. |
| `ANONPROXY_MODELS_DIR` | `~/.anonproxy/models` | Directory where trained `ner` models live. |
| `ANONPROXY_MODELS_REPO` | `jfreemansh/Anonproxy` | GitHub repository whose newest `models-*` release `anonproxy model fetch` downloads from. |
| `ANONPROXY_NER_THRESHOLD` | `0.5` | Entity probability at which `ner` flags a token. Lower catches more and over-redacts more. |
| `ANONPROXY_ALLOW_DEGRADED` | `0` | `1` lets `up` / `serve` start even when a configured detector cannot load; by default they refuse. |
| `ANONPROXY_TOLERANT` | `true` | Tolerant restoration (vs. exact). |
| `ANONPROXY_EPHEMERAL` | `false` | In-memory vault, nothing persisted on disk. |
| `ANONPROXY_VAULT_PASSPHRASE` / `_KEYFILE` | *(empty)* | Encrypt the vault at rest (AES-GCM envelope). Either var enables it. See [Encrypted vaults at rest](#encrypted-vaults-at-rest). |
| `ANONPROXY_AUDIT` | `true` | Serve the `/audit` dashboard. |
| `ANONPROXY_PROFILE_DIR` | `~/.anonproxy/profiles` | Directory storing engagement profile JSON files. |
| `ANONPROXY_EXPORTS_DIR` | `~/.anonproxy/exports` | Close-out evidence output root. |
| `PORT` / `HOST` | `8099` / `127.0.0.1` | Proxy listen address (kept off 8080 so Burp can run alongside it). |
| `ANTHROPIC_UPSTREAM` | `https://api.anthropic.com` | Anthropic upstream. |
| `OPENAI_UPSTREAM` | `https://api.openai.com` | Any OpenAI-compatible endpoint (OpenRouter, Groq, Together, etc.), with or without trailing `/v1`. |
| `GOOGLE_UPSTREAM` | `https://generativelanguage.googleapis.com` | Google Gemini REST API upstream. |
| `ANONPROXY_API_TOKEN` | *(empty)* | Require `X-Anonproxy-Token` on the engine API and `/audit`. **Empty means unauthenticated** — set this if reachable by anything outside your isolated host. |
| `ANONPROXY_STRICT` | `false` | Fail closed (`502`) instead of forwarding unredacted when a request body cannot be parsed as JSON. |

---

## Engagement profiles (`scripts/anon` & CLI)

One JSON profile per client carries the full context — engagement id (vault isolation), scope seed, detector chain, model, and port. Both `anonproxy ...` and `scripts/anon ...` share the same profiles under `~/.anonproxy/profiles/`.

```bash
scripts/anon profile new acme-web --scope "acme.com,portal.acme.com,DC01" --notes "web app test"
scripts/anon up acme-web --daemon      # detached; logs under ~/.anonproxy/logs/
scripts/anon env acme-web --copy       # client export lines → clipboard
scripts/anon stop                      # reap the daemon
scripts/anon close acme-web            # export JSON+CSV evidence + wipe vault
```

`profile set|list|show|edit|rm` manage profiles; `up <profile>` without `--daemon` runs in the foreground like `serve`; `vault-prune --type ... --contains ... --yes` cleans individual artifacts out of an engagement vault (dry-run by default).

### Managing trained `ner` models

```bash
scripts/anon model fetch                                        # download published model (GitHub release)
scripts/anon model install ~/Downloads/anonproxy-ner-run.zip    # ...or your own zip, folder, or https URL
scripts/anon model list                                         # * marks the default
scripts/anon model use <name>                                   # switch default model
scripts/anon profile set acme-web --detectors regex,ner         # or: profile new ... --detectors regex,ner
scripts/anon verify --profile acme-web                          # verify that exact chain
```

Models live in `~/.anonproxy/models/<name>/`. `model fetch` downloads the newest `models-*` release (`--tag`, `--asset`, `--repo`, or `ANONPROXY_MODELS_REPO` override) and verifies the file against GitHub's recorded SHA-256 before installing. Maintainers publish new releases with:

```bash
gh release create models-v2 <model zip> --title "pentest-ner models" --notes "trained on synthetic data"
```

> **Ephemeral profiles (`--ephemeral`):** nothing is written to disk, so closing *after* stopping finds no mappings. Export while the proxy is still running, or keep disk persistence on when close-out evidence matters.

---

## macOS menu-bar app (`Anonbar.app`)

Prebuilt self-contained bundles (`Anonbar-macos-arm64.zip` and `Anonbar-macos-intel.zip`, Python runtime embedded) live on the [Releases](https://github.com/jfreemansh/Anonproxy/releases) page. The app shares profiles and vaults with the CLI and provides:

- Engagement switcher & **＋ New engagement…** form (name, scope, detection, port, notes, ephemeral toggle)
- **Detection** menu (`v0.4.1+`) to download/install a trained model or switch between Trained model (`regex,ner`), Ollama, both, or regex-only
- Start/Stop, Copy client env, Open `/audit`, `verify`, and one-click **Export & archive vault…**

To build and install from source instead:

```bash
scripts/install_anonbar.sh      # builds + installs /Applications/Anonbar.app
open -a Anonbar                 # or Spotlight: ⌘Space → "Anonbar"
```

Rebuild when `scripts/anonbar.swift` changes. Auto-start at login via *System Settings → General → Login Items*. Env overrides: `ANONPROXY_HOME`, `PYTHON_BIN`.

---

## Encrypted vaults at rest

By default each engagement vault is a SQLite file under `~/.anonproxy/vaults/`. To encrypt it at rest (AES-GCM envelope, `<engagement>.sqlite.enc`):

```bash
export ANONPROXY_VAULT_PASSPHRASE="pick something long"   # or ANONPROXY_VAULT_KEYFILE=/path/to/key
python -m anonproxy serve --engagement acme-2026
```

**Recommended one-time machine key** — automatically encrypts every engagement (CLI and menu-bar app) with nothing to type per session:

```bash
mkdir -p ~/.anonproxy && openssl rand -base64 32 > ~/.anonproxy/vault.key && chmod 600 ~/.anonproxy/vault.key
```

While running, plaintext exists only in process memory and a private temp file deleted on exit. A wrong passphrase or missing keyfile fails cleanly rather than corrupting or recreating the vault; existing plaintext vaults are adopted (encrypted) on first write, and `close` removes the encrypted envelope along with everything else. `/audit` shows a 🔒 pill when encrypted.

---

## Audit dashboard & engagement workflow

Open `http://127.0.0.1:8099/audit` (or `python -m anonproxy audit`) to inspect every `original → surrogate` mapping live — filterable by type and low-confidence score, with counts and CSV export. It serves a strict nonce-based `Content-Security-Policy`, warns if accessed off-loopback, honours `ANONPROXY_API_TOKEN`, and can be disabled with `ANONPROXY_AUDIT=false`. If any detector errors mid-session, the stats bar shows a red `⚠ <name> failed ×N` pill.

Typical engagement loop:

1. **One engagement id per client** (`--engagement acme-2026` or a profile) so vaults never cross clients.
2. Run the proxy locally — proxy, vault, and local detector (`ner` or Ollama) all stay on your machine.
3. Watch coverage live at `/audit`; use `vault-prune` if a noisy false positive enters the vault.
4. At close-out, run `anonproxy close <profile>` (or `anonproxy export --engagement acme-2026`) for JSON/CSV evidence, then archive or wipe the vault.
