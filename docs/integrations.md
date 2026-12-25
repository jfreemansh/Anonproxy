# Integrations (LLM Clients, Burp Suite, MCP, Docker)

Anonproxy listens on **`127.0.0.1:8099`** (kept off `8080` so Burp Suite can run alongside it with zero port conflict) and exposes one shared vault across all front ends.

---

## LLM APIs (Anthropic, OpenAI, Gemini)

### Anthropic / Claude Code

```bash
export ANTHROPIC_BASE_URL=http://127.0.0.1:8099
claude
```

Direct API call example (extended `thinking` blocks and streaming SSE deltas are handled natively):

```bash
python -m anonproxy serve --engagement acme-2026 &
SCAN=$(nmap -sV dc01.acmecorp.local)

curl -s http://127.0.0.1:8099/v1/messages \
  -H "x-api-key: $ANTHROPIC_API_KEY" \
  -H "anthropic-version: 2023-06-01" \
  -H "content-type: application/json" \
  -d "$(jq -n --arg scan "$SCAN" '{
        model: "claude-sonnet-4-6",
        max_tokens: 1024,
        messages: [{role:"user", content:("Analyse this scan and suggest next steps:\n" + $scan)}]
      }')"
```

Upstream only sees surrogates (e.g. `203.0.113.47`, `host-ab12cd9.pentest.local`), and your reply comes back with real values restored — even if the model bolded or re-cased them.

### OpenAI-compatible SDKs (OpenAI, OpenRouter, Groq, Together)

Point `base_url` at `http://127.0.0.1:8099/v1` and set `OPENAI_UPSTREAM` to your provider's base URL (with or without trailing `/v1`). `/v1/chat/completions`, `/v1/completions`, and `/v1/responses` (Responses API, sync and streaming) are all supported natively.

### Google Gemini REST API

`/v1beta/...` endpoints (including `streamGenerateContent`, `countTokens`, and `functionCall`/`functionResponse` tool payloads) are handled natively; auth headers and query keys pass through untouched. Override the default `generativelanguage.googleapis.com` host with `GOOGLE_UPSTREAM`.

```bash
curl -s "http://127.0.0.1:8099/v1beta/models/gemini-2.5-flash:generateContent?key=$GEMINI_API_KEY" \
  -H 'content-type: application/json' \
  -d '{"contents":[{"role":"user","parts":[{"text":"Analyse this scan:\n'"$SCAN"'"}]}]}'
```

### Quick offline CLI test

```bash
echo 'Host dc01.acmecorp.local at 10.20.0.10, NTLM 8846f7eaee8fb117ad06bdd830b7586c' \
  | python -m anonproxy anon --engagement acme-2026
```

---

## Burp Suite extension

Three workflows, all sharing one engagement vault with Claude Code and SDK clients:

1. **Claude Code / MCP** — nothing to configure in Burp; MCP tool results flow through the proxy (`ANTHROPIC_BASE_URL`) like any other tool output.
2. **Right-click → Copy anonymized** — select any request/response in Proxy history, Repeater, or a message editor to copy full anonymized HTTP text to your clipboard. Fails closed if the engine is unreachable.
3. **Repeater pointed at an LLM endpoint** — add `X-Anonproxy: anon` to anonymize the `Cookie` header and body outbound and restore the response inbound.

The extension tracks the engine's active engagement automatically; pin one explicitly with `-Danonproxy.engagement=acme-2026`. Download `anonproxy-burp.jar` from [Releases](https://github.com/jfreemansh/Anonproxy/releases) (or build with `cd burp && gradle jar`) and load via *Extensions → Add → Java*. Full details in [`burp/README.md`](../burp/README.md).

---

## MCP stdio wrapper (`anonproxy mcp`)

Wrap any stdio MCP server so server→host tool results are anonymized before entering model context and host→server `params.arguments` are restored before reaching the local tool:

```jsonc
// .mcp.json — point the host at the wrapper instead of the server binary
{
  "mcpServers": {
    "nmap": {
      "command": "anonproxy",
      "args": ["mcp", "--", "nmap-mcp-server", "--some-flag"]
    }
  }
}
```

Replaces detected entities in `result.content[].text`, `structuredContent`, `uri`, resource `contents[].text`, and legacy string `content` (with a 16 MiB line buffer for large outputs) while preserving JSON-RPC ids and methods verbatim.

---

## Docker Compose

Everything binds to `127.0.0.1` only (`8099` for proxy, `11434` for Ollama).

### With bundled Ollama

```bash
ENGAGEMENT_ID=acme-2026 docker compose up -d
docker compose exec ollama ollama pull qwen3:4b     # one-time
```

### With the trained `ner` model (no Ollama)

Fetch or install a model on the host once (`anonproxy model fetch` or `anonproxy model install <zip or folder>`), then start with the override file — it mounts `~/.anonproxy/models` read-only, sets `regex,ner`, and skips pulling/starting `ollama`:

```bash
ENGAGEMENT_ID=acme-2026 docker compose -f docker-compose.yml -f docker-compose.ner.yml up -d --build
```

To stack both `ner` and Ollama in Docker:

```bash
ENGAGEMENT_ID=acme-2026 ANONPROXY_NER_DETECTORS=regex,ner,ollama \
  docker compose --profile ollama -f docker-compose.yml -f docker-compose.ner.yml up -d --build
```
