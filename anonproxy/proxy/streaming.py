"""
True streaming deanonymization of SSE responses.

Unlike the original (which buffered the whole response before restoring), this
restores surrogates *as they stream* using a per-content-block hold-back buffer
(`StreamRestorer`).  A surrogate split across two SSE deltas is reassembled
before it is restored, so the client still sees real values with low latency.

Two correctness contracts:

* Tool-argument fragments (Anthropic input_json_delta, OpenAI function
  arguments) are a JSON document the client assembles incrementally, so
  restored originals are JSON-string-escaped at substitution time
  (StreamRestorer(escape_originals=True), selected here via json_args=True).
  Plain text deltas are restored verbatim.
* A stream can end without its closing events (upstream 429/overload, cut
  connection). Both stream functions flush every outstanding hold-back
  buffer when the upstream ends, whatever way it ends — otherwise the held
  tail (for short blocks, the entire text) is silently swallowed.
"""
from __future__ import annotations

import codecs
import json
import logging
from typing import AsyncIterator

log = logging.getLogger("anonproxy.stream")


async def _lines(aiter_bytes: AsyncIterator[bytes]) -> AsyncIterator[str]:
    """Yield complete text lines (without trailing newline) from a byte stream."""
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    buf = ""
    async for chunk in aiter_bytes:
        buf += decoder.decode(chunk)
        while "\n" in buf:
            line, buf = buf.split("\n", 1)
            yield line
    buf += decoder.decode(b"", final=True)
    if buf:
        yield buf


def _data_event(event: str, payload: dict) -> str:
    return f"event: {event}\ndata: {json.dumps(payload)}\n\n"


# Anthropic content_block_delta.delta.type -> the field that carries the text
# to restore. text_delta covers plain text blocks; input_json_delta covers a
# streamed tool_use call's arguments (partial_json) and must be restored too,
# or a client executing the tool call acts on the surrogate instead of the
# real value.
_DELTA_FIELD = {
    "text_delta": "text",
    "thinking_delta": "thinking",
    "input_json_delta": "partial_json",
}


async def anthropic_stream(engine, aiter_bytes) -> AsyncIterator[str]:
    restorers: dict[int, tuple[object, str]] = {}  # idx -> (StreamRestorer, delta type)
    raw_acc: dict[int, str] = {}   # idx -> accumulated raw fragment (tool args)
    done: set[int] = set()         # idx whose JSON completed and was flushed

    def _emit_tail(idx: int) -> str:
        """Flush a finished block's hold-back and return the SSE event, or ''."""
        entry = restorers.pop(idx, None)
        if entry is None:
            return ""
        sr, dtype = entry
        tail = sr.flush()
        raw_acc.pop(idx, None)
        done.add(idx)
        if tail:
            field = _DELTA_FIELD[dtype]
            return _data_event("content_block_delta", {
                "type": "content_block_delta", "index": idx,
                "delta": {"type": dtype, field: tail},
            })
        return ""

    try:
        pending_event: str | None = None   # passthrough "event:" line, held so
        # an injected tail can be emitted BEFORE its event block (SSE blocks
        # run to the blank line — emitting a tail after the event: line would
        # fuse it into that block and get both dropped by the client).
        async for line in _lines(aiter_bytes):
            if not line.startswith("data:"):
                # event: / blank / comment lines pass through verbatim
                if line.startswith("event:"):
                    pending_event = line + "\n"
                    continue
                if pending_event is not None:
                    yield pending_event
                    pending_event = None
                yield line + "\n"
                continue
            raw = line[len("data:"):].strip()
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                if pending_event is not None:
                    yield pending_event
                    pending_event = None
                yield line + "\n"
                continue

            etype = obj.get("type")
            dtype = (obj.get("delta") or {}).get("type")
            field = _DELTA_FIELD.get(dtype)
            if etype == "content_block_delta" and field:
                idx = obj.get("index", 0)
                if idx in done:
                    pending_event = None
                    continue        # block already fully delivered
                entry = restorers.get(idx)
                if entry is None:
                    entry = restorers[idx] = (
                        engine.stream_restorer(json_args=(dtype == "input_json_delta")),
                        dtype,
                    )
                sr, _ = entry
                fragment = obj["delta"].get(field, "")
                obj["delta"][field] = sr.push(fragment)
                if pending_event is not None:
                    yield pending_event
                    pending_event = None
                yield f"data: {json.dumps(obj)}\n\n"
                if dtype == "input_json_delta":
                    # The moment the accumulated arguments form complete JSON,
                    # flush — never wait for content_block_stop or teardown.
                    # Upstream has been observed ending streams without
                    # closing events; the tail must not ride on them.
                    acc = raw_acc.get(idx, "") + fragment
                    raw_acc[idx] = acc
                    try:
                        json.loads(acc)
                    except json.JSONDecodeError:
                        pass
                    else:
                        tail_event = _emit_tail(idx)
                        if tail_event:
                            yield tail_event
            elif etype == "content_block_stop":
                idx = obj.get("index", 0)
                tail_event = _emit_tail(idx)
                if tail_event:
                    yield tail_event          # BEFORE the stop block — never fused into it
                if pending_event is not None:
                    yield pending_event
                    pending_event = None
                yield f"data: {json.dumps(obj)}\n\n"
            else:
                if pending_event is not None:
                    yield pending_event
                    pending_event = None
                yield f"data: {json.dumps(obj)}\n\n"
    finally:
        if pending_event is not None:
            yield pending_event
        # Stream ended without closing events (429/overload, cut connection):
        # flush whatever is still held so the client receives the tail.
        for idx in list(restorers):
            tail_event = _emit_tail(idx)
            if tail_event:
                yield tail_event


async def openai_stream(engine, aiter_bytes) -> AsyncIterator[str]:
    restorers: dict[int, object] = {}                     # choice index -> content restorer
    tool_restorers: dict[tuple[int, int], object] = {}    # (choice index, call index) -> restorer
    raw_args: dict[tuple[int, int], str] = {}             # accumulated raw arguments
    done_tools: set[tuple[int, int]] = set()

    def _flush_all() -> AsyncIterator[str]:
        async def _gen():
            for idx, sr in restorers.items():
                tail = sr.flush()
                if tail:
                    chunk = {"choices": [{"index": idx, "delta": {"content": tail}}]}
                    yield f"data: {json.dumps(chunk)}\n\n"
            for (cidx, tidx), sr in tool_restorers.items():
                tail = sr.flush()
                if tail:
                    chunk = {"choices": [{"index": cidx, "delta": {"tool_calls": [
                        {"index": tidx, "function": {"arguments": tail}}
                    ]}}]}
                    yield f"data: {json.dumps(chunk)}\n\n"
            restorers.clear()
            tool_restorers.clear()
            raw_args.clear()
        return _gen()

    try:
        async for line in _lines(aiter_bytes):
            if not line.startswith("data:"):
                yield line + "\n"
                continue
            raw = line[len("data:"):].strip()
            if raw == "[DONE]":
                async for piece in _flush_all():
                    yield piece
                yield "data: [DONE]\n\n"
                continue
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                yield line + "\n"
                continue
            for choice in obj.get("choices", []):
                delta = choice.get("delta") or {}
                cidx = choice.get("index", 0)
                content = delta.get("content")
                if isinstance(content, str) and content:
                    sr = restorers.get(cidx)
                    if sr is None:
                        sr = restorers[cidx] = engine.stream_restorer()
                    delta["content"] = sr.push(content)
                # streamed function-call arguments — same leak risk as content
                for tc in delta.get("tool_calls") or []:
                    if not isinstance(tc, dict):
                        continue
                    fn = tc.get("function") or {}
                    args = fn.get("arguments")
                    if isinstance(args, str) and args:
                        tidx = tc.get("index", 0)
                        key = (cidx, tidx)
                        if key in done_tools:
                            continue
                        sr = tool_restorers.get(key)
                        if sr is None:
                            sr = tool_restorers[key] = engine.stream_restorer(json_args=True)
                        pushed = sr.push(args)
                        acc = raw_args.get(key, "") + args
                        raw_args[key] = acc
                        try:
                            json.loads(acc)
                        except json.JSONDecodeError:
                            fn["arguments"] = pushed
                        else:
                            tail = sr.flush()
                            done_tools.add(key)
                            raw_args.pop(key, None)
                            tool_restorers.pop(key, None)
                            fn["arguments"] = pushed + tail
            yield f"data: {json.dumps(obj)}\n\n"
    finally:
        # Upstream ended without [DONE]: same contract as anthropic_stream.
        async for piece in _flush_all():
            yield piece


async def gemini_stream(engine, aiter_bytes) -> AsyncIterator[str]:
    """Streaming deanonymization for Gemini ``streamGenerateContent?alt=sse``."""
    from . import transform

    restorers: dict[tuple[int, int], object] = {}

    def _flush_all() -> list[str]:
        events: list[str] = []
        for (cidx, _pidx), sr in list(restorers.items()):
            tail = sr.flush()
            if tail:
                chunk = {"candidates": [{"index": cidx,
                                         "content": {"role": "model",
                                                     "parts": [{"text": tail}]}}]}
                events.append(f"data: {json.dumps(chunk)}\n\n")
        restorers.clear()
        return events

    try:
        async for line in _lines(aiter_bytes):
            line = line.rstrip("\r")
            if not line.startswith("data:"):
                yield line + "\n"
                continue
            raw = line[len("data:"):].strip()
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                yield line + "\n"
                continue
            for c_pos, cand in enumerate(obj.get("candidates") or []):
                if not isinstance(cand, dict):
                    continue
                cidx = cand.get("index", c_pos)
                content = cand.get("content")
                if not isinstance(content, dict):
                    continue
                parts = content.get("parts")
                if not isinstance(parts, list):
                    continue
                for pidx, part in enumerate(parts):
                    if not isinstance(part, dict):
                        continue
                    if isinstance(part.get("text"), str) and part["text"]:
                        key = (cidx, pidx)
                        sr = restorers.get(key)
                        if sr is None:
                            sr = restorers[key] = engine.stream_restorer()
                        part["text"] = sr.push(part["text"])
                    elif "functionCall" in part:
                        part["functionCall"] = transform.deanonymize_json(
                            engine, part["functionCall"])
            yield f"data: {json.dumps(obj)}\n\n"
    finally:
        for ev in _flush_all():
            yield ev


async def openai_responses_stream(engine, aiter_bytes) -> AsyncIterator[str]:
    """Streaming deanonymization for OpenAI Responses API (/v1/responses)."""
    from . import transform

    text_restorers: dict[tuple[int, int], object] = {}
    arg_restorers: dict[int, object] = {}
    pending_event: str | None = None

    def _emit_text_tail(key: tuple[int, int]) -> str:
        sr = text_restorers.pop(key, None)
        if sr is None:
            return ""
        tail = sr.flush()
        if not tail:
            return ""
        oidx, cidx = key
        return _data_event("response.output_text.delta", {
            "type": "response.output_text.delta",
            "output_index": oidx,
            "content_index": cidx,
            "delta": tail,
        })

    def _emit_arg_tail(oidx: int) -> str:
        sr = arg_restorers.pop(oidx, None)
        if sr is None:
            return ""
        tail = sr.flush()
        if not tail:
            return ""
        return _data_event("response.function_call_arguments.delta", {
            "type": "response.function_call_arguments.delta",
            "output_index": oidx,
            "delta": tail,
        })

    try:
        async for line in _lines(aiter_bytes):
            line = line.rstrip("\r")
            if not line.startswith("data:"):
                if line.startswith("event:"):
                    pending_event = line + "\n"
                    continue
                if pending_event is not None:
                    yield pending_event
                    pending_event = None
                yield line + "\n"
                continue
            raw = line[len("data:"):].strip()
            if raw == "[DONE]":
                for key in list(text_restorers):
                    ev = _emit_text_tail(key)
                    if ev:
                        yield ev
                for oidx in list(arg_restorers):
                    ev = _emit_arg_tail(oidx)
                    if ev:
                        yield ev
                if pending_event is not None:
                    yield pending_event
                    pending_event = None
                yield "data: [DONE]\n\n"
                continue
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError:
                if pending_event is not None:
                    yield pending_event
                    pending_event = None
                yield line + "\n"
                continue

            etype = obj.get("type")
            if etype == "response.output_text.delta" and isinstance(obj.get("delta"), str):
                key = (obj.get("output_index", 0), obj.get("content_index", 0))
                sr = text_restorers.get(key)
                if sr is None:
                    sr = text_restorers[key] = engine.stream_restorer()
                obj["delta"] = sr.push(obj["delta"])
            elif etype == "response.function_call_arguments.delta" and isinstance(obj.get("delta"), str):
                oidx = obj.get("output_index", 0)
                sr = arg_restorers.get(oidx)
                if sr is None:
                    sr = arg_restorers[oidx] = engine.stream_restorer(json_args=True)
                obj["delta"] = sr.push(obj["delta"])
            elif etype == "response.output_text.done":
                key = (obj.get("output_index", 0), obj.get("content_index", 0))
                ev = _emit_text_tail(key)
                if ev:
                    yield ev
                obj = transform.deanonymize_json(engine, obj)
            elif etype == "response.function_call_arguments.done":
                oidx = obj.get("output_index", 0)
                ev = _emit_arg_tail(oidx)
                if ev:
                    yield ev
                obj = transform.deanonymize_json(engine, obj)
            elif etype in ("response.output_item.done", "response.completed"):
                for key in list(text_restorers):
                    ev = _emit_text_tail(key)
                    if ev:
                        yield ev
                for oidx in list(arg_restorers):
                    ev = _emit_arg_tail(oidx)
                    if ev:
                        yield ev
                obj = transform.deanonymize_json(engine, obj)

            if pending_event is not None:
                yield pending_event
                pending_event = None
            yield f"data: {json.dumps(obj)}\n\n"
    finally:
        if pending_event is not None:
            yield pending_event
        for key in list(text_restorers):
            ev = _emit_text_tail(key)
            if ev:
                yield ev
        for oidx in list(arg_restorers):
            ev = _emit_arg_tail(oidx)
            if ev:
                yield ev
