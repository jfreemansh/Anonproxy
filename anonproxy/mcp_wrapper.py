"""
MCP stdio wrapper — run any MCP server under the anonymizer.

    anonproxy mcp -- <server-command> [args...]

Point your MCP host (Claude Code, Claude Desktop, ...) at this instead of the
server binary. Host -> server traffic passes through untouched (tool-call
arguments originate locally); server -> host traffic has every detected
entity replaced before it enters model context, so tool RESULTS from client
infrastructure never leak upstream. Restoration happens on the way back out
via the normal engine vault, so the host still reads real values.

Framing: MCP stdio is newline-delimited JSON-RPC. Lines that fail to parse as
JSON are relayed verbatim (defensive; spec says they shouldn't occur).
"""
from __future__ import annotations

import asyncio
import json
import logging
import sys

from .config import Settings
from .engine import Engine

log = logging.getLogger("anonproxy.mcp")


def deanonymize_mcp_message(engine: Engine, obj):
    """Restore surrogates in host -> server tool-call arguments.

    If the host is not routed through the HTTP proxy (or passes a surrogate
    returned by an earlier tool result back into a new tool call), restoring
    ``params.arguments`` lets the local MCP server act on the real target.
    Idempotent when values are already real.
    """
    if not isinstance(obj, dict):
        return obj
    params = obj.get("params")
    if not isinstance(params, dict) or "arguments" not in params:
        return obj
    if not engine.vault.all_mappings():
        return obj
    out = dict(obj)
    out_params = dict(params)
    out_params["arguments"] = _deanon_all(engine, params["arguments"])
    out["params"] = out_params
    return out


def _deanon_all(engine, val):
    if isinstance(val, str):
        return engine.deanonymize(val)
    if isinstance(val, list):
        return [_deanon_all(engine, v) for v in val]
    if isinstance(val, dict):
        return {k: _deanon_all(engine, v) for k, v in val.items()}
    return val
def anonymize_mcp_message(engine: Engine, obj):
    """Rewrite text-bearing leaves of an outbound MCP message.

    Covered shapes: result.content[] entries ({type:'text', text}), legacy
    string `content`, resource contents[].text, and any other 'text' leaf.
    Everything else (ids, methods, params, metadata) is left intact.
    """
    return _walk(engine, obj)


def _walk_all(engine, val):
    """Recursively anonymize every string leaf (used for MCP structuredContent)."""
    if isinstance(val, str):
        return engine.anonymize(val, is_tool_output=True) if val.strip() else val
    if isinstance(val, list):
        return [_walk_all(engine, v) for v in val]
    if isinstance(val, dict):
        return {k: _walk_all(engine, v) for k, v in val.items()}
    return val


def _walk(engine, val):
    if isinstance(val, list):
        return [_walk(engine, v) for v in val]
    if isinstance(val, dict):
        out = {}
        for k, v in val.items():
            if isinstance(v, str) and k in ("text", "content", "uri"):
                out[k] = engine.anonymize(v, is_tool_output=True)
            elif k == "structuredContent":
                out[k] = _walk_all(engine, v)
            else:
                out[k] = _walk(engine, v)
        return out
    return val


async def wrap(argv: list[str], engine: Engine) -> int:
    if not argv:
        print("mcp: no server command given "
              "(usage: anonproxy mcp -- <command> [args...])", file=sys.stderr)
        return 2

    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=None,                       # server logs flow straight through
        limit=16 * 1024 * 1024,            # 16 MiB lines for large nmap/Burp tool outputs
    )

    async def host_to_server():
        loop = asyncio.get_event_loop()
        while True:
            line = await loop.run_in_executor(None, sys.stdin.readline)
            if not line:
                break
            stripped = line.rstrip("\n")
            if stripped.lstrip().startswith(("{", "[")):
                try:
                    msg = json.loads(stripped)
                    msg = await asyncio.to_thread(deanonymize_mcp_message, engine, msg)
                    proc.stdin.write((json.dumps(msg, separators=(",", ":")) + "\n").encode())
                    await proc.stdin.drain()
                    continue
                except json.JSONDecodeError:
                    pass
            proc.stdin.write(line.encode())
            await proc.stdin.drain()
        try:
            proc.stdin.close()
        except (BrokenPipeError, ProcessLookupError):
            pass

    async def server_to_host():
        while True:
            raw = await proc.stdout.readline()
            if not raw:
                break
            line = raw.decode(errors="replace").rstrip("\n")
            if line.lstrip().startswith(("{", "[")):
                try:
                    msg = json.loads(line)
                    msg = await asyncio.to_thread(anonymize_mcp_message, engine, msg)
                    sys.stdout.write(json.dumps(msg, separators=(",", ":")) + "\n")
                    sys.stdout.flush()
                    continue
                except json.JSONDecodeError:
                    pass                      # defensive: relay non-JSON verbatim
            sys.stdout.write(line + "\n")
            sys.stdout.flush()

    host_task = asyncio.create_task(host_to_server())
    server_task = asyncio.create_task(server_to_host())

    # Drain stdin first; keep reading child output until it EOFs (well-behaved
    # MCP servers exit on stdin EOF). A lingering server gets a short grace
    # period, then termination — cancelling the reader outright would discard
    # buffered results (the exact bug this wrapper's tests exist to prevent).
    await host_task
    try:
        await asyncio.wait_for(server_task, timeout=10)
    except asyncio.TimeoutError:
        log.warning("MCP server did not exit after stdin EOF — terminating")
        try:
            proc.terminate()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(server_task, timeout=5)
        except asyncio.TimeoutError:
            pass
    rc = await proc.wait()
    return rc if rc >= 0 else 0


def main(argv: list[str], settings: Settings | None = None) -> int:
    logging.basicConfig(level=logging.WARNING,
                        format="%(name)s %(levelname)s %(message)s")
    engine = Engine(settings=settings or Settings())
    try:
        return asyncio.run(wrap(argv, engine))
    finally:
        engine.vault.close()
