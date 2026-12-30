import asyncio
import json
import os
import socket
import subprocess
import sys

import httpx
import pytest
from mcp import Client, StdioServerParameters

from regoshield_mcp.server import create_server
from regoshield_mcp.service import RegoShield

TOOLS = {
    "validate_manifest",
    "mutate_manifest",
    "detect_drift",
    "explain_violation",
    "search_policy_kb",
    "test_policies",
}


async def test_tools_over_mcp(shield, example):
    async with Client(create_server(shield)) as client:
        tools = (await client.list_tools()).tools
        assert {t.name for t in tools} == TOOLS
        assert all(t.annotations.read_only_hint for t in tools)
        result = await client.call_tool(
            "validate_manifest", {"manifest": example("insecure-deployment.yaml")}
        )
        assert json.loads(result.content[0].text)["summary"]["status"] == "fail"


async def test_tool_errors_reach_the_client(shield):
    async with Client(create_server(shield)) as client:
        result = await client.call_tool("validate_manifest", {"manifest": "a: ["})
        assert result.is_error
        assert "Invalid YAML" in result.content[0].text


async def test_real_stdio_server(settings, example):
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "regoshield_mcp.server"], env=dict(os.environ)
    )
    async with Client(params) as client:
        result = await client.call_tool(
            "mutate_manifest", {"manifest": example("insecure-deployment.yaml")}
        )
        assert json.loads(result.content[0].text)["changed"]


async def test_opa_server_gives_the_same_answer(shield, make, settings, example):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    process = subprocess.Popen(
        [settings.opa_bin, "run", "--server", "--addr", f"127.0.0.1:{port}", settings.policy_dir],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        async with httpx.AsyncClient() as client:
            for _ in range(100):
                try:
                    if (await client.get(f"{url}/health")).is_success:
                        break
                except httpx.HTTPError:
                    pass
                await asyncio.sleep(0.1)
        text = example("insecure-deployment.yaml")
        assert await RegoShield(make(opa_url=url)).mutate(text) == await shield.mutate(text)
    finally:
        process.terminate()
        process.wait()


def cli(*args, stdin=""):
    return subprocess.run(
        [sys.executable, "-m", "regoshield_mcp.cli", *args],
        input=stdin,
        capture_output=True,
        text=True,
        check=False,
    )


@pytest.mark.parametrize(
    ("name", "code"),
    [
        ("secure-deployment.yaml", 0),
        ("insecure-deployment.yaml", 1),
    ],
)
def test_cli_validate_exit_codes(settings, example, name, code):
    assert cli("validate", "-", stdin=example(name)).returncode == code


def test_cli_errors_exit_2(settings):
    result = cli("validate", "/no/such/file")
    assert result.returncode == 2
    assert "Cannot read" in result.stderr


def test_cli_fix_prints_only_yaml_on_stdout(settings, example):
    fixed = cli("fix", "-", stdin=example("insecure-deployment.yaml"))
    assert "RS009" in fixed.stderr
    check = json.loads(cli("validate", "-", "--json", stdin=fixed.stdout).stdout)
    assert {v["id"] for v in check["resources"][0]["violations"]} == {"RS009", "RS010"}
