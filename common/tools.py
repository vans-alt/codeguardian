"""MCP client: how every agent reaches its tools.

In Azure (and Docker Compose) tools are called over MCP streamable HTTP.
With LOCAL_INPROCESS=true the same tool functions are imported and called
directly, which makes local debugging and tests easy.
"""
from __future__ import annotations

import asyncio
import importlib
import inspect
import json
from datetime import timedelta

from .config import get_settings

SERVERS = {
    "repo": ("repo_mcp_url", "mcp_servers.repo_mcp.server"),
    "analysis": ("analysis_mcp_url", "mcp_servers.analysis_mcp.server"),
    "github": ("github_mcp_url", "mcp_servers.github_mcp.server"),
}


class ToolError(RuntimeError):
    pass


async def _call_inprocess(module: str, tool: str, args: dict):
    fn = getattr(importlib.import_module(module), tool)
    if inspect.iscoroutinefunction(fn):
        return await fn(**args)
    return await asyncio.to_thread(fn, **args)


async def _call_remote(url: str, tool: str, args: dict, timeout: float):
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    async with streamablehttp_client(url, timeout=30, sse_read_timeout=timeout) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            res = await session.call_tool(tool, args, read_timeout_seconds=timedelta(seconds=timeout))
    text = "".join(getattr(c, "text", "") for c in res.content)
    if res.isError:
        raise ToolError(f"{tool}: {text[:500]}")
    sc = getattr(res, "structuredContent", None)
    if isinstance(sc, dict) and sc:
        return sc
    return json.loads(text) if text else {}


async def call_tool(server: str, tool: str, args: dict | None = None, timeout: float = 600) -> dict:
    s = get_settings()
    url_attr, module = SERVERS[server]
    args = {k: v for k, v in (args or {}).items() if v is not None}
    if s.local_inprocess:
        return await _call_inprocess(module, tool, args)
    last: Exception | None = None
    for attempt in range(2):  # one retry on transport errors
        try:
            return await _call_remote(getattr(s, url_attr), tool, args, timeout)
        except ToolError:
            raise
        except Exception as exc:  # network / transport
            last = exc
            await asyncio.sleep(2 * (attempt + 1))
    raise ToolError(f"MCP {server}.{tool} unreachable: {last}")
