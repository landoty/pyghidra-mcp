import json

import pytest
from mcp import ClientSession
from mcp.client.stdio import stdio_client

from pyghidra_mcp.context import PyGhidraContext
from pyghidra_mcp.models import DisassembledFunction


@pytest.mark.asyncio
async def test_disassemble_function_by_name(server_params, test_binary):
    """Test disassemble_function tool using a function name."""
    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            binary_name = PyGhidraContext._gen_unique_bin_name(server_params.args[-1])
            result = await session.call_tool(
                "disassemble_function",
                {"binary_name": binary_name, "name_or_address": "main"},
            )

            assert result is not None
            assert result.content is not None
            assert len(result.content) > 0

            data = json.loads(result.content[0].text)
            disasm = DisassembledFunction(**data)

            assert "main" in disasm.name
            assert disasm.entry_point != ""
            assert disasm.instruction_count > 0
            assert len(disasm.instructions) == disasm.instruction_count

            first = disasm.instructions[0]
            assert first.address != ""
            assert first.mnemonic != ""
            assert first.bytes != ""

            # Entry point should match the first instruction's address
            assert disasm.entry_point == first.address


@pytest.mark.asyncio
async def test_disassemble_function_by_address(server_params, test_binary):
    """Test disassemble_function tool using an address resolved from a prior symbol search."""
    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            binary_name = PyGhidraContext._gen_unique_bin_name(server_params.args[-1])

            # First, get the address of function_one via symbol search
            sym_result = await session.call_tool(
                "search_symbols_by_name",
                {"binary_name": binary_name, "query": "function_one"},
            )
            sym_data = json.loads(sym_result.content[0].text)
            symbols = sym_data.get("symbols", [])
            assert len(symbols) > 0

            address = symbols[0]["address"]

            # Now disassemble by address
            result = await session.call_tool(
                "disassemble_function",
                {"binary_name": binary_name, "name_or_address": address},
            )

            data = json.loads(result.content[0].text)
            disasm = DisassembledFunction(**data)

            assert disasm.instruction_count > 0
            assert len(disasm.instructions) > 0


@pytest.mark.asyncio
async def test_disassemble_function_max_instructions(server_params, test_binary):
    """Test that max_instructions limits the returned instruction count."""
    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            binary_name = PyGhidraContext._gen_unique_bin_name(server_params.args[-1])
            result = await session.call_tool(
                "disassemble_function",
                {"binary_name": binary_name, "name_or_address": "main", "max_instructions": 2},
            )

            data = json.loads(result.content[0].text)
            disasm = DisassembledFunction(**data)

            assert disasm.instruction_count <= 2
            assert len(disasm.instructions) <= 2
