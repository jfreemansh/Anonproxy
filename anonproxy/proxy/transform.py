"""Anonymize outbound request payloads; deanonymize inbound responses.

Handles both the Anthropic Messages shape and the OpenAI chat-completions shape.
Only natural-language / tool-output fields are anonymized — model names, roles,
and control fields are left untouched. Tool-call payloads (Anthropic
``tool_use.input``, OpenAI ``tool_calls[].function.arguments``) ARE anonymized:
once the client echoes a prior assistant turn back in conversation history, any
real values used in a tool call (hosts, creds, paths) would otherwise reach the
LLM provider unredacted.
"""
from __future__ import annotations

import json
from typing import Any


def _anon_str(engine, s: str) -> str:
    if isinstance(s, str) and s.strip():
        return engine.anonymize(s, is_tool_output=True)
    return s


def _anon_value(engine, val: Any) -> Any:
    """Recursively anonymize every string leaf in an arbitrary JSON value."""
    if isinstance(val, str):
        return _anon_str(engine, val)
    if isinstance(val, list):
        return [_anon_value(engine, v) for v in val]
    if isinstance(val, dict):
        return {k: _anon_value(engine, v) for k, v in val.items()}
    return val


def _anon_content(engine, content: Any) -> Any:
    """Content may be a plain string or a list of typed blocks."""
    if isinstance(content, str):
        return _anon_str(engine, content)
    if isinstance(content, list):
        out = []
        for block in content:
            if isinstance(block, dict):
                b = dict(block)
                if isinstance(b.get("text"), str):
                    b["text"] = _anon_str(engine, b["text"])
                # Anthropic extended thinking block
                if isinstance(b.get("thinking"), str):
                    b["thinking"] = _anon_str(engine, b["thinking"])
                # Anthropic tool_result: content is str or list of text blocks
                if "content" in b:
                    b["content"] = _anon_content(engine, b["content"])
                # Anthropic tool_use: input is the real tool-call arguments
                if b.get("type") == "tool_use" and isinstance(b.get("input"), dict):
                    b["input"] = _anon_value(engine, b["input"])
                out.append(b)
            else:
                out.append(block)
        return out
    return content


def _anon_tool_call(engine, tc: Any) -> Any:
    """OpenAI tool_calls[]: function.arguments is a JSON-encoded string."""
    if not isinstance(tc, dict):
        return tc
    tc = dict(tc)
    fn = tc.get("function")
    if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
        try:
            args = json.loads(fn["arguments"])
        except json.JSONDecodeError:
            args = None
        if args is not None:
            fn = dict(fn)
            fn["arguments"] = json.dumps(_anon_value(engine, args))
            tc["function"] = fn
        elif fn["arguments"].strip():
            # Malformed/partial JSON in history: still anonymize as text so
            # raw secrets don't leak through on a parse error.
            fn = dict(fn)
            fn["arguments"] = _anon_str(engine, fn["arguments"])
            tc["function"] = fn
    return tc


def _sanitize_anthropic_messages(messages: list) -> list:
    """Drop empty / whitespace-only text content blocks.

    Upstream rejects them ('text content blocks must be non-empty'). They
    arise when a truncated stream delivered only empty deltas for a block
    and the client stored the block anyway — the poison then replays in
    every subsequent request and 400s the session forever.
    """
    out = []
    for m in messages:
        if not isinstance(m, dict):
            out.append(m)
            continue
        content = m.get("content")
        if isinstance(content, list):
            blocks = []
            for b in content:
                if not isinstance(b, dict):
                    blocks.append(b)
                    continue
                if b.get("type") == "text" and isinstance(b.get("text"), str) \
                        and not b["text"].strip():
                    continue                      # empty text block — drop
                if b.get("type") == "tool_result" and isinstance(b.get("content"), list):
                    inner = [c for c in b["content"] if not (
                        isinstance(c, dict) and c.get("type") == "text"
                        and isinstance(c.get("text"), str) and not c["text"].strip())]
                    b = {**b, "content": inner if inner else " "}
                blocks.append(b)
            if not blocks:
                blocks = [{"type": "text", "text": " "}]
            m = {**m, "content": blocks}
        elif isinstance(content, str) and not content.strip():
            m = {**m, "content": " "}
        out.append(m)
    return out


def anonymize_anthropic_request(engine, body: dict) -> dict:
    body = dict(body)
    if "system" in body:
        body["system"] = _anon_content(engine, body["system"])
    if isinstance(body.get("messages"), list):
        body["messages"] = [
            {**m, "content": _anon_content(engine, m.get("content"))}
            if isinstance(m, dict) else m
            for m in body["messages"]
        ]
        body["messages"] = _sanitize_anthropic_messages(body["messages"])
    return body


def anonymize_gemini_request(engine, body):
    """Google generativelanguage shape: redact parts[].text leaves as well as
    tool-call payloads (functionCall.args, functionResponse.response) so roles,
    model names and tool schemas stay intact."""
    return _anon_gemini_value(engine, body)


def _anon_gemini_value(engine, val):
    if isinstance(val, list):
        return [_anon_gemini_value(engine, v) for v in val]
    if isinstance(val, dict):
        out = {}
        for k, v in val.items():
            if k == "text" and isinstance(v, str):
                out[k] = _anon_str(engine, v)
            elif k == "functionCall" and isinstance(v, dict):
                fc = dict(v)
                if "args" in fc:
                    fc["args"] = _anon_value(engine, fc["args"])
                out[k] = fc
            elif k == "functionResponse" and isinstance(v, dict):
                fr = dict(v)
                if "response" in fr:
                    fr["response"] = _anon_value(engine, fr["response"])
                out[k] = fr
            else:
                out[k] = _anon_gemini_value(engine, v)
        return out
    return val


def anonymize_openai_request(engine, body: dict) -> dict:
    body = dict(body)
    if "prompt" in body:
        prompt = body["prompt"]
        if isinstance(prompt, str):
            body["prompt"] = _anon_str(engine, prompt)
        elif isinstance(prompt, list):
            body["prompt"] = [
                _anon_str(engine, p) if isinstance(p, str) else p
                for p in prompt
            ]
    if isinstance(body.get("messages"), list):
        new = []
        for m in body["messages"]:
            if not isinstance(m, dict):
                new.append(m)
                continue
            m = dict(m)
            if "content" in m:
                m["content"] = _anon_content(engine, m["content"])
            if isinstance(m.get("tool_calls"), list):
                m["tool_calls"] = [_anon_tool_call(engine, tc) for tc in m["tool_calls"]]
            new.append(m)
        body["messages"] = new
    return body


def anonymize_openai_responses_request(engine, body: dict) -> dict:
    """OpenAI Responses API (/v1/responses): ``instructions`` + ``input``."""
    body = dict(body)
    if isinstance(body.get("instructions"), str):
        body["instructions"] = _anon_str(engine, body["instructions"])
    inp = body.get("input")
    if isinstance(inp, str):
        body["input"] = _anon_str(engine, inp)
    elif isinstance(inp, list):
        new_items = []
        for item in inp:
            if isinstance(item, str):
                new_items.append(_anon_str(engine, item))
                continue
            if not isinstance(item, dict):
                new_items.append(item)
                continue
            it = dict(item)
            if "content" in it:
                it["content"] = _anon_content(engine, it["content"])
            if it.get("type") == "function_call" and isinstance(it.get("arguments"), str):
                try:
                    args = json.loads(it["arguments"])
                except json.JSONDecodeError:
                    args = None
                if args is not None:
                    it["arguments"] = json.dumps(_anon_value(engine, args))
                elif it["arguments"].strip():
                    it["arguments"] = _anon_str(engine, it["arguments"])
            if it.get("type") == "function_call_output" and "output" in it:
                it["output"] = _anon_content(engine, it["output"])
            new_items.append(it)
        body["input"] = new_items
    return body


def deanonymize_json(engine, obj: Any) -> Any:
    """Recursively restore real values in any JSON-like response structure."""
    if isinstance(obj, str):
        return engine.deanonymize(obj)
    if isinstance(obj, list):
        return [deanonymize_json(engine, x) for x in obj]
    if isinstance(obj, dict):
        return {k: deanonymize_json(engine, v) for k, v in obj.items()}
    return obj
