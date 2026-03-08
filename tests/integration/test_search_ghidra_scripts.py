import json
from pathlib import Path

import pytest
from mcp import ClientSession
from mcp.client.stdio import stdio_client

from pyghidra_mcp.models import GhidraScriptSearchResults


@pytest.mark.asyncio
async def test_search_ghidra_scripts_default(server_params_no_input):
    """Test search_ghidra_scripts returns results with default query (match all)."""
    async with stdio_client(server_params_no_input) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            result = await session.call_tool("search_ghidra_scripts", {})

            assert result is not None
            data = json.loads(result.content[0].text)
            results = GhidraScriptSearchResults(**data)

            assert results.total > 0
            assert len(results.scripts) > 0

            for script in results.scripts:
                assert script.name.endswith(".py")
                assert script.path != ""
                assert Path(script.path).exists()


@pytest.mark.asyncio
async def test_search_ghidra_scripts_regex_filter(server_params_no_input):
    """Test that regex query filters results correctly."""
    async with stdio_client(server_params_no_input) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            result = await session.call_tool(
                "search_ghidra_scripts", {"query": "decompil", "limit": 10}
            )

            data = json.loads(result.content[0].text)
            results = GhidraScriptSearchResults(**data)

            assert results.query == "decompil"
            # Should find at least one decompiler-related script from Ghidra's built-ins
            assert results.total > 0
            for script in results.scripts:
                name_match = "decompil" in script.name.lower()
                desc_match = "decompil" in script.description.lower()
                assert name_match or desc_match


@pytest.mark.asyncio
async def test_search_ghidra_scripts_no_match(server_params_no_input):
    """Test that a non-matching query returns an empty list without error."""
    async with stdio_client(server_params_no_input) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            result = await session.call_tool(
                "search_ghidra_scripts",
                {"query": "ZZZNOMATCH_XYZABC_IMPOSSIBLE_STRING_12345"},
            )

            data = json.loads(result.content[0].text)
            results = GhidraScriptSearchResults(**data)

            assert results.total == 0
            assert results.scripts == []


@pytest.mark.asyncio
async def test_search_ghidra_scripts_limit(server_params_no_input):
    """Test that limit parameter is respected."""
    async with stdio_client(server_params_no_input) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            result = await session.call_tool("search_ghidra_scripts", {"query": ".*", "limit": 3})

            data = json.loads(result.content[0].text)
            results = GhidraScriptSearchResults(**data)

            assert len(results.scripts) <= 3
