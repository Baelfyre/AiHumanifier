# @codebase_provenance_JEO

from __future__ import annotations

import asyncio
import json
import os
import sys
import unittest
from importlib.util import find_spec
from pathlib import Path

from tests.helpers import git_status, make_repository


class MCPHandshakeTests(unittest.TestCase):
    @unittest.skipUnless(find_spec("mcp"), "MCP extra not installed")
    def test_local_stdio_handshake_and_read_only_audit(self) -> None:
        from mcp import ClientSession
        from mcp.client.stdio import StdioServerParameters, stdio_client

        temporary, root, commit = make_repository(
            {"src/app.js": "function privateMarker() { return 1; }\n"}
        )
        before = git_status(root)
        env = {
            "AIHUMANIFIER_ALLOWED_ROOTS": os.fspath(root),
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "TEMP": os.environ.get("TEMP", ""),
            "TMP": os.environ.get("TMP", ""),
            "PYTHONIOENCODING": "utf-8",
        }
        parameters = StdioServerParameters(
            command=sys.executable,
            args=["-m", "aihumanifier.mcp_server"],
            env=env,
            cwd=Path(__file__).resolve().parents[1],
        )

        async def exercise() -> tuple[set[str], bool, str]:
            async with stdio_client(parameters) as (read_stream, write_stream):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    listed = await session.list_tools()
                    result = await session.call_tool(
                        "audit",
                        {"root": os.fspath(root), "commit_id": commit, "mode": "full"},
                    )
                    return (
                        {tool.name for tool in listed.tools},
                        result.is_error,
                        json.dumps(result.model_dump(), ensure_ascii=False),
                    )

        try:
            names, is_error, payload = asyncio.run(exercise())
            self.assertEqual(names, {"audit", "analyze", "compare", "report"})
            self.assertTrue(is_error)  # Target audit held pending mode qualification.
            self.assertNotIn("privateMarker", payload)
            self.assertNotIn("privateMarker", payload)
            self.assertEqual(before, git_status(root))
        finally:
            temporary.cleanup()


if __name__ == "__main__":
    unittest.main()
