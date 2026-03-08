import json
import os
import tempfile

import pytest
from mcp import ClientSession
from mcp.client.stdio import stdio_client

from pyghidra_mcp.context import PyGhidraContext
from pyghidra_mcp.models import ScriptResult


@pytest.mark.asyncio
async def test_run_ghidra_script_inline_code(server_params, test_binary):
    """Test run_ghidra_script with inline script_code."""
    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            binary_name = PyGhidraContext._gen_unique_bin_name(server_params.args[-1])
            result = await session.call_tool(
                "run_ghidra_script",
                {
                    "binary_name": binary_name,
                    "script_code": "print(currentProgram.getName())",
                },
            )

            assert result is not None
            data = json.loads(result.content[0].text)
            script_result = ScriptResult(**data)

            assert script_result.error is None
            assert script_result.output.strip() != ""
            # The output should contain part of the binary name
            assert script_result.binary_name != ""


@pytest.mark.asyncio
async def test_run_ghidra_script_captures_multiple_prints(server_params, test_binary):
    """Test that multiple print statements are all captured."""
    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            binary_name = PyGhidraContext._gen_unique_bin_name(server_params.args[-1])
            result = await session.call_tool(
                "run_ghidra_script",
                {
                    "binary_name": binary_name,
                    "script_code": "print('line1')\nprint('line2')\nprint('line3')",
                },
            )

            data = json.loads(result.content[0].text)
            script_result = ScriptResult(**data)

            assert script_result.error is None
            assert "line1" in script_result.output
            assert "line2" in script_result.output
            assert "line3" in script_result.output


@pytest.mark.asyncio
async def test_run_ghidra_script_script_path(server_params, test_binary):
    """Test run_ghidra_script with a script_path to a file on disk."""
    script_content = "print('hello from file')\nprint(currentProgram.getName())\n"

    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", delete=False) as f:
        f.write(script_content)
        script_file = f.name

    try:
        async with stdio_client(server_params) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()

                binary_name = PyGhidraContext._gen_unique_bin_name(server_params.args[-1])
                result = await session.call_tool(
                    "run_ghidra_script",
                    {"binary_name": binary_name, "script_path": script_file},
                )

                data = json.loads(result.content[0].text)
                script_result = ScriptResult(**data)

                assert script_result.error is None
                assert "hello from file" in script_result.output
    finally:
        os.unlink(script_file)


@pytest.mark.asyncio
async def test_run_ghidra_script_exception_captured(server_params, test_binary):
    """Test that script exceptions are captured in the error field, not propagated."""
    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            binary_name = PyGhidraContext._gen_unique_bin_name(server_params.args[-1])
            result = await session.call_tool(
                "run_ghidra_script",
                {
                    "binary_name": binary_name,
                    "script_code": (
                        "print('before error')\n"
                        "raise ValueError('test error')\n"
                        "print('after error')"
                    ),
                },
            )

            data = json.loads(result.content[0].text)
            script_result = ScriptResult(**data)

            assert script_result.error is not None
            assert "test error" in script_result.error
            # Output before the exception should still be captured
            assert "before error" in script_result.output


@pytest.mark.asyncio
async def test_run_ghidra_script_no_code_or_path_raises(server_params, test_binary):
    """Test that omitting both script_code and script_path returns an MCP error."""
    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            binary_name = PyGhidraContext._gen_unique_bin_name(server_params.args[-1])
            result = await session.call_tool(
                "run_ghidra_script",
                {"binary_name": binary_name},
            )

            # Should get an error response (isError=True) not a ScriptResult
            assert result.isError is True
