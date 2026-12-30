"""Ask OPA for decisions, through a running server or the local `opa` binary."""

import asyncio
import json
from typing import Any

import httpx

from .config import Settings
from .errors import RegoShieldError

TIMEOUT = 30
QUERY = (
    '{"applicable": data.regoshield.validation.applicable, '
    '"violations": data.regoshield.validation.violations, '
    '"patches": data.regoshield.mutation.patches}'
)
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2}


class OpaClient:
    def __init__(self, settings: Settings):
        self.settings = settings

    async def evaluate(self, doc: dict[str, Any]) -> dict[str, Any]:
        """Return {applicable, violations, patches} for one resource."""
        decision = await (self._http(doc) if self.settings.opa_url else self._binary(doc))
        # A missing decision must never look like a pass.
        if not isinstance(decision, dict) or not {"applicable", "violations", "patches"} <= set(
            decision
        ):
            raise RegoShieldError("OPA returned no decision. Are the RegoShield policies loaded?")
        decision["violations"].sort(
            key=lambda v: (SEVERITY_ORDER.get(v["severity"], 9), v["id"], v["path"])
        )
        decision["patches"].sort(key=lambda p: p["path"])
        return decision

    async def _http(self, doc: dict[str, Any]) -> Any:
        url = f"{self.settings.opa_url.rstrip('/')}/v1/query"
        body = {"query": f"result = {QUERY}", "input": doc}
        try:
            async with httpx.AsyncClient(timeout=TIMEOUT) as client:
                response = await client.post(url, json=body)
                response.raise_for_status()
                rows = response.json().get("result") or []
        except (httpx.HTTPError, ValueError) as exc:
            raise RegoShieldError(f"OPA server at {self.settings.opa_url} failed: {exc}") from exc
        return rows[0].get("result") if rows else None

    async def _binary(self, doc: dict[str, Any]) -> Any:
        code, out, err = await self._run(
            "eval",
            "--format=json",
            "--stdin-input",
            "--data",
            str(self.settings.policy_dir),
            QUERY,
            stdin=json.dumps(doc).encode(),
        )
        if code != 0:
            raise RegoShieldError(f"OPA evaluation failed: {(err or out).strip()}")
        rows = json.loads(out).get("result") or []
        return rows[0]["expressions"][0]["value"] if rows else None

    async def test_policies(self) -> dict[str, Any]:
        """Strictly compile the policy folder, then run its unit tests."""
        folder = str(self.settings.policy_dir)
        code, out, err = await self._run("check", "--strict", folder)
        if code != 0:
            return {"passed": False, "stage": "compile", "output": (err or out).strip()}
        code, out, err = await self._run("test", "--verbose", folder)
        output = (out + err).strip()
        # `opa test` exits 0 when it finds no tests at all.
        return {"passed": code == 0 and "PASS:" in output, "stage": "test", "output": output}

    async def _run(self, *args: str, stdin: bytes = b"") -> tuple[int, str, str]:
        if not self.settings.policy_dir.is_dir():
            raise RegoShieldError(f"Policy folder not found: {self.settings.policy_dir}")
        try:
            process = await asyncio.create_subprocess_exec(
                self.settings.opa_bin,
                *args,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            raise RegoShieldError(
                f"Cannot run '{self.settings.opa_bin}'. Install OPA "
                "(https://www.openpolicyagent.org/docs/#running-opa), or set OPA_BIN or OPA_URL."
            ) from exc
        try:
            out, err = await asyncio.wait_for(process.communicate(stdin), TIMEOUT)
        except TimeoutError as exc:
            raise RegoShieldError(f"OPA took longer than {TIMEOUT} seconds") from exc
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
        return process.returncode, out.decode(), err.decode()
