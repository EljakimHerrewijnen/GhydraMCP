#!/usr/bin/env python3
"""Called by BackendReloadChecks against an isolated loader, never a live Ghidra port."""

import asyncio
import json
import os
from pathlib import Path
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def check(port: int, artifact: str, token_file: str):
    # Run the actual tool registrations without normal discovery of other Ghidra ports.
    startup = f"""
import bridge_mcp_hydra as bridge
bridge.current_instance_port = {port}
bridge.active_instances[{port}] = {{"url": "http://127.0.0.1:{port}"}}
bridge.mcp.run(transport="stdio")
"""
    environment = dict(os.environ, GHYDRAMCP_UPDATE_TOKEN_FILE=token_file)
    environment.pop("GHYDRAMCP_UPDATE_TOKEN", None)
    parameters = StdioServerParameters(command=sys.executable, args=["-c", startup], env=environment,
                                      cwd=str(Path(__file__).resolve().parents[1]))
    async with stdio_client(parameters) as (reader, writer):
        async with ClientSession(reader, writer) as session:
            await session.initialize()

            async def call(name, arguments):
                response = await session.call_tool(name, arguments)
                assert not response.isError, response
                result = json.loads("".join(item.text for item in response.content if item.type == "text"))
                assert result["success"], result
                return result["result"]

            async def finish(expected):
                deadline = asyncio.get_running_loop().time() + 15
                while True:
                    status = await call("plugin_update_status", {"port": port})
                    if status.get("job", {}).get("finished"):
                        assert status["job"]["state"] == "succeeded", status
                        assert status["active"]["build"] == expected, status
                        return
                    assert asyncio.get_running_loop().time() < deadline, status
                    await asyncio.sleep(0.02)

            initial = await call("plugin_update_status", {"port": port})
            assert initial["active"]["build"] == "first", initial
            await call("plugin_update", {"path": artifact, "port": port})
            await finish("second")
            await call("plugin_rollback", {"port": port})
            await finish("first")
            assert "plugin_update" in {tool.name for tool in (await session.list_tools()).tools}


if __name__ == "__main__":
    asyncio.run(check(int(sys.argv[1]), sys.argv[2], sys.argv[3]))
    print("MCP session survived backend update and rollback")
