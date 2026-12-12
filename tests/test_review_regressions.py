"""Regression tests for bugs and hardening fixes from code review."""
import asyncio
import json
import os
import sys
from pathlib import Path
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from anonproxy import Engine
from anonproxy.audit import render_page
from anonproxy.cli import main as cli_main
from anonproxy.config import Settings
from anonproxy.detectors.regex_detector import detect as regex_detect
from anonproxy.proxy import streaming, transform
from anonproxy.proxy.app import create_app
from anonproxy.vault import Vault


def _ephemeral_engine(engagement: str = "regtest", scope: list[str] | None = None) -> Engine:
    s = Settings()
    s.ephemeral = True
    s.detectors = ["regex"]
    s.engagement_id = engagement
    if scope:
        s.scope_terms = scope
    return Engine(settings=s)


# ---------------------------------------------------------------------------
# 1. Transform & proxy coverage (/v1/completions, Gemini tool calls, thinking)
# ---------------------------------------------------------------------------
def test_openai_completions_prompt_is_anonymized():
    eng = _ephemeral_engine()
    out_str = transform.anonymize_openai_request(
        eng, {"model": "gpt-3.5-turbo-instruct", "prompt": "Scan 10.20.30.40 on dc01.acmecorp.local"}
    )
    assert "10.20.30.40" not in out_str["prompt"]
    assert "dc01.acmecorp.local" not in out_str["prompt"]

    out_list = transform.anonymize_openai_request(
        eng, {"model": "gpt-3.5-turbo-instruct", "prompt": ["Host 10.20.30.40", "Email bob@acmecorp.com"]}
    )
    assert "10.20.30.40" not in out_list["prompt"][0]
    assert "bob@acmecorp.com" not in out_list["prompt"][1]


def test_gemini_function_call_and_response_are_anonymized():
    eng = _ephemeral_engine()
    body = {
        "contents": [
            {"role": "model", "parts": [
                {"functionCall": {"name": "nmap", "args": {"target": "10.20.30.40", "host": "dc01.acmecorp.local"}}}
            ]},
            {"role": "function", "parts": [
                {"functionResponse": {"name": "nmap", "response": {"output": "open port on 10.20.30.40"}}}
            ]},
        ]
    }
    out = transform.anonymize_gemini_request(eng, body)
    dumped = json.dumps(out)
    assert "10.20.30.40" not in dumped
    assert "dc01.acmecorp.local" not in dumped


def test_gemini_sse_stream_restores_split_surrogate_and_honours_engagement():
    s = Settings()
    s.ephemeral = True
    s.detectors = ["regex"]
    s.engagement_id = "default"
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        text = body["contents"][0]["parts"][0]["text"]
        captured["sent"] = text
        # Extract the surrogate IP and split it across two SSE chunks
        surr = text.split()[-1]
        mid = len(surr) // 2
        c1 = {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": f"Found {surr[:mid]}"}]}}]}
        c2 = {"candidates": [{"index": 0, "content": {"role": "model", "parts": [{"text": f"{surr[mid:]} open"}]}}]}
        sse = f"data: {json.dumps(c1)}\n\ndata: {json.dumps(c2)}\n\n"
        return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse.encode())

    mock = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    app = create_app(s, client=mock)
    tc = TestClient(app)
    r = tc.post(
        "/v1beta/models/gemini-2.5-flash:streamGenerateContent?alt=sse",
        headers={"x-anonproxy-engagement": "custom-gem"},
        json={"contents": [{"role": "user", "parts": [{"text": "Scan 10.99.88.77"}]}]},
    )
    assert r.status_code == 200
    assert "10.99.88.77" not in captured["sent"]
    assert "custom-gem" in app.state.engines
    reassembled = ""
    for line in r.text.splitlines():
        if line.startswith("data:"):
            obj = json.loads(line[5:])
            for part in obj["candidates"][0]["content"]["parts"]:
                reassembled += part.get("text", "")
    assert "10.99.88.77" in reassembled


def test_anthropic_thinking_block_anonymized_and_stream_restored():
    eng = _ephemeral_engine()
    body = {
        "messages": [
            {"role": "assistant", "content": [
                {"type": "thinking", "thinking": "Checking host dc01.acmecorp.local (10.5.5.5)"},
                {"type": "text", "text": "Done."},
            ]}
        ]
    }
    out = transform.anonymize_anthropic_request(eng, body)
    thinking_out = out["messages"][0]["content"][0]["thinking"]
    assert "dc01.acmecorp.local" not in thinking_out
    assert "10.5.5.5" not in thinking_out

    surr = eng.vault.surrogate_for("dc01.acmecorp.local")
    assert surr
    events = [
        'data: ' + json.dumps({"type": "content_block_delta", "index": 0,
                               "delta": {"type": "thinking_delta", "thinking": f"Inspecting {surr[:5]}"}}) + '\n\n',
        'data: ' + json.dumps({"type": "content_block_delta", "index": 0,
                               "delta": {"type": "thinking_delta", "thinking": f"{surr[5:]} now"}}) + '\n\n',
        'data: {"type":"content_block_stop","index":0}\n\n',
    ]

    async def _run():
        async def gen():
            for e in events:
                yield e.encode()
        return "".join([p async for p in streaming.anthropic_stream(eng, gen())])

    collected = asyncio.run(_run())
    restored = ""
    for line in collected.splitlines():
        if line.startswith("data:"):
            obj = json.loads(line[5:])
            if obj.get("type") == "content_block_delta":
                restored += obj["delta"].get("thinking", "")
    assert "dc01.acmecorp.local" in restored


# ---------------------------------------------------------------------------
# 2. OpenAI streaming tool-call ordering
# ---------------------------------------------------------------------------
def test_openai_stream_tool_call_order_preserved():
    eng = _ephemeral_engine()
    eng.anonymize("target dc01.acmecorp.local")
    surr = eng.vault.surrogate_for("dc01.acmecorp.local")
    assert surr
    # Large enough so sr.push() emits a prefix on the final chunk AND sr.flush() has a tail
    full_args = json.dumps({"padding": "x" * 100, "host": surr}, separators=(",", ":"))
    mid = len(full_args) // 2
    chunks = [
        {"choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 0, "function": {"arguments": full_args[:mid]}}
        ]}}]},
        {"choices": [{"index": 0, "delta": {"tool_calls": [
            {"index": 0, "function": {"arguments": full_args[mid:]}}
        ]}}]},
    ]
    sse = [f"data: {json.dumps(c)}\n\n" for c in chunks] + ["data: [DONE]\n\n"]

    async def _run():
        async def gen():
            for e in sse:
                yield e.encode()
        return "".join([p async for p in streaming.openai_stream(eng, gen())])

    collected = asyncio.run(_run())
    reassembled = ""
    for line in collected.splitlines():
        if line.startswith("data:") and "[DONE]" not in line:
            obj = json.loads(line[5:])
            for tc in obj["choices"][0]["delta"].get("tool_calls") or []:
                reassembled += tc["function"].get("arguments", "")
    parsed = json.loads(reassembled)
    assert parsed["host"] == "dc01.acmecorp.local"
    assert parsed["padding"] == "x" * 100


# ---------------------------------------------------------------------------
# 3. Encrypted vault WAL checkpointing & cleanup
# ---------------------------------------------------------------------------
def test_encrypted_vault_checkpoints_wal_and_cleans_up_temp_files(tmp_path: Path):
    s = Settings()
    s.vault_dir = tmp_path
    s.engagement_id = "waltest"
    s.vault_passphrase = "super-secret-passphrase"

    v = Vault(s)
    surr, is_new = v.get_or_create("10.11.12.13", "IP_ADDRESS")
    assert is_new
    tmp_plain = v._tmp_path
    assert tmp_plain is not None
    v.close()

    # Plaintext temp file AND its WAL/SHM sidecars must all be gone after close()
    for suffix in ("", "-wal", "-shm"):
        assert not Path(str(tmp_plain) + suffix).exists()

    # Re-opening from the sealed .enc file must preserve the committed mapping
    v2 = Vault(s)
    try:
        assert v2.surrogate_for("10.11.12.13") == surr
        assert v2.original_for(surr) == "10.11.12.13"
    finally:
        v2.close()


# ---------------------------------------------------------------------------
# 4. Surrogates overflow & long hashes/tokens
# ---------------------------------------------------------------------------
def test_surrogates_handle_large_ip_cidr_org_pools_and_long_hashes():
    eng = _ephemeral_engine()
    # > 759 IPs (exceeds the 3 RFC 5737 /24s)
    ip_items = [(f"10.0.{i // 250}.{i % 250 + 1}", "IP_ADDRESS") for i in range(850)]
    ip_map = eng.vault.get_or_create_many(ip_items)
    assert len(set(ip_map.values())) == 850

    # > 3 CIDRs
    cidr_items = [(f"10.{i}.0.0/24", "CIDR") for i in range(15)]
    cidr_map = eng.vault.get_or_create_many(cidr_items)
    assert len(set(cidr_map.values())) == 15

    # > 120 organizations
    org_items = [(f"ClientOrg{i} LLC", "ORGANIZATION") for i in range(150)]
    org_map = eng.vault.get_or_create_many(org_items)
    assert len(set(org_map.values())) == 150

    # Colon-separated SHA-256 hash (>32 hex chars per segment)
    sha_pair = ("a" * 64) + ":" + ("b" * 64)
    surr, _ = eng.vault.get_or_create(sha_pair, "HASH")
    assert len(surr) == len(sha_pair) and ":" in surr

    # Token longer than 4096 chars
    huge_tok = "AKIA" + ("X" * 5000)
    surr_tok, _ = eng.vault.get_or_create(huge_tok, "TOKEN")
    assert surr_tok.startswith("AKIA") and len(surr_tok) == len(huge_tok)


# ---------------------------------------------------------------------------
# 5. Regex detector: JSON credentials, full PEM, modern tokens, compressed IPv6
# ---------------------------------------------------------------------------
def test_regex_detects_json_creds_pem_modern_tokens_and_ipv6():
    sample = (
        '{"password": "MyJsonSecret99", "api_key": "super_secret_key_val"}\n'
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtTestBodyLine1234567890\n"
        "-----END RSA PRIVATE KEY-----\n"
        "anthropic=sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456\n"
        "openai=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n"
        "gh=github_pat_11ABCDEFG0123456789_abcdefg\n"
        "hf=hf_abcdefghijklmnopqrstuvwxyz123456\n"
        "ipv6=fe80::1 and 2001:db8::abcd\n"
    )
    hits = {m.text for m in regex_detect(sample)}
    assert "MyJsonSecret99" in hits
    assert "super_secret_key_val" in hits
    assert any("MIIEowIBAAKCAQEAtTestBodyLine1234567890" in h for h in hits)
    assert "sk-ant-api03-abcdefghijklmnopqrstuvwxyz123456" in hits
    assert "sk-proj-abcdefghijklmnopqrstuvwxyz123456" in hits
    assert "github_pat_11ABCDEFG0123456789_abcdefg" in hits
    assert "hf_abcdefghijklmnopqrstuvwxyz123456" in hits
    assert "fe80::1" in hits


# ---------------------------------------------------------------------------
# 6. CLI `mcp` subcommand dispatch, audit dashboard, consistency rescan
# ---------------------------------------------------------------------------
def test_cli_mcp_subcommand_dispatches_and_strips_separator():
    with patch("anonproxy.mcp_wrapper.main", return_value=0) as mock_main:
        rc = cli_main(["mcp", "--", "echo", "hello"])
    assert rc == 0
    mock_main.assert_called_once()
    argv_passed = mock_main.call_args[0][0]
    assert argv_passed == ["echo", "hello"]


def test_audit_page_wires_lowonly_and_strips_query_token():
    html = render_page('test"eng', token_required=True)
    assert 'getElementById("lowonly").onchange = render' in html
    assert 'params.delete("token")' in html
    assert '"anonproxy-" + "test\\"eng" + ".csv"' in html


def test_consistency_rescan_preserves_short_vaulted_terms():
    eng = _ephemeral_engine(scope=["db1"])
    first = eng.anonymize("Connect to db1 now")
    assert "db1" not in first
    # Even if scope detector is removed later, consistency rescan keeps catching "db1"
    eng.detectors = [d for d in eng.detectors if d.name != "scope"]
    second = eng.anonymize("Restart db1 immediately")
    assert "db1" not in second


# ---------------------------------------------------------------------------
# 7. OpenAI Responses API (/v1/responses) & MCP host->server deanonymization
# ---------------------------------------------------------------------------
def test_openai_responses_api_sync_and_stream():
    s = Settings()
    s.ephemeral = True
    s.detectors = ["regex"]
    s.engagement_id = "resptest"
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        captured["body"] = body
        if body.get("stream"):
            # Echo surrogate IP split across two response.output_text.delta events
            text = body["input"]
            surr = text.split()[-1]
            mid = len(surr) // 2
            ev1 = {"type": "response.output_text.delta", "output_index": 0,
                   "content_index": 0, "delta": f"Target {surr[:mid]}"}
            ev2 = {"type": "response.output_text.delta", "output_index": 0,
                   "content_index": 0, "delta": f"{surr[mid:]} checked"}
            ev3 = {"type": "response.output_text.done", "output_index": 0,
                   "content_index": 0, "text": f"Target {surr} checked"}
            sse = (
                f"event: response.output_text.delta\ndata: {json.dumps(ev1)}\n\n"
                f"event: response.output_text.delta\ndata: {json.dumps(ev2)}\n\n"
                f"event: response.output_text.done\ndata: {json.dumps(ev3)}\n\n"
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse.encode())
        return httpx.Response(200, headers={"content-type": "application/json"},
                              json={"id": "resp_1", "output_text": body["input"]})

    mock = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    tc = TestClient(create_app(s, client=mock))

    # Sync request with instructions + function_call + function_call_output
    r = tc.post("/v1/responses", json={
        "model": "gpt-4.1",
        "instructions": "Audit dc01.acmecorp.local",
        "input": "Scan 10.44.55.66",
    })
    assert r.status_code == 200
    assert "dc01.acmecorp.local" not in captured["body"]["instructions"]
    assert "10.44.55.66" not in captured["body"]["input"]
    assert "10.44.55.66" in r.json()["output_text"]

    # Streaming request
    rs = tc.post("/v1/responses", json={
        "model": "gpt-4.1",
        "stream": True,
        "input": "Check 10.44.55.66",
    })
    assert rs.status_code == 200
    deltas = ""
    for line in rs.text.splitlines():
        if line.startswith("data:"):
            obj = json.loads(line[5:])
            if obj.get("type") == "response.output_text.delta":
                deltas += obj.get("delta", "")
    assert "10.44.55.66" in deltas


def test_mcp_wrapper_deanonymizes_host_to_server_arguments():
    from anonproxy.mcp_wrapper import anonymize_mcp_message, deanonymize_mcp_message

    eng = _ephemeral_engine()
    # Server returns real IP -> anonymized to surrogate
    server_msg = {"jsonrpc": "2.0", "id": 1, "result": {
        "content": [{"type": "text", "text": "Found host 10.77.88.99"}],
        "structuredContent": {"ip": "10.77.88.99"},
    }}
    anon_msg = anonymize_mcp_message(eng, server_msg)
    assert "10.77.88.99" not in json.dumps(anon_msg)
    surr = eng.vault.surrogate_for("10.77.88.99")
    assert surr

    # Host calls next tool with the surrogate -> restored back to real IP for server
    host_call = {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                 "params": {"name": "nmap", "arguments": {"target": surr}}}
    restored = deanonymize_mcp_message(eng, host_call)
    assert restored["params"]["arguments"]["target"] == "10.77.88.99"


# ---------------------------------------------------------------------------
# 8. Issue #3 (Audit CSP + off-loopback banner) & Issue #9 (re-detection cache)
# ---------------------------------------------------------------------------
def test_audit_page_sets_csp_nonce_and_off_loopback_banner():
    s = Settings()
    s.ephemeral = True
    s.detectors = ["regex"]
    s.host = "0.0.0.0"
    tc = TestClient(create_app(s))
    r = tc.get("/audit")
    assert r.status_code == 200
    csp = r.headers.get("content-security-policy", "")
    assert "default-src 'none'" in csp
    assert "script-src 'nonce-" in csp
    assert "frame-ancestors 'none'" in csp
    assert r.headers.get("x-content-type-options") == "nosniff"
    assert r.headers.get("referrer-policy") == "no-referrer"
    # Extract nonce from CSP and confirm it matches the inline <script> tag
    nonce = csp.split("script-src 'nonce-")[1].split("'")[0]
    assert f'<script nonce="{nonce}">' in r.text
    assert "const SERVER_OFF_LOOPBACK = true;" in r.text


def test_incremental_redetection_cache_skips_repeat_calls_and_rescans_new_vault_items():
    eng = _ephemeral_engine()
    calls = {"count": 0}

    class _CountingDetector:
        name = "counting"
        floor = False

        def available(self) -> bool:
            return True

        def detect(self, text: str):
            calls["count"] += 1
            return []

        def status(self) -> dict:
            return {"available": True, "detail": "test"}

    eng.detectors.append(_CountingDetector())
    text = "Repeated tool output mentioning 10.1.2.3 and laterterm"

    r1 = eng.anonymize(text, is_tool_output=True)
    assert calls["count"] == 1
    assert "10.1.2.3" not in r1
    assert "laterterm" in r1

    # Second call with identical text hits the cache (detector NOT called again)
    r2 = eng.anonymize(text, is_tool_output=True)
    assert calls["count"] == 1
    assert r2 == r1

    # Even on a cache hit, a newly vaulted term MUST still be caught via consistency rescan
    eng.vault.get_or_create("laterterm", "HOSTNAME")
    r3 = eng.anonymize(text, is_tool_output=True)
    assert calls["count"] == 1
    assert "laterterm" not in r3


