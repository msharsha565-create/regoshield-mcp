"""MCP server. Tools only read and return data; nothing is written or applied to a cluster."""

import functools
from collections.abc import Awaitable, Callable
from typing import Annotated, Any, Literal

from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from . import __version__
from .config import Settings
from .errors import RegoShieldError
from .service import RegoShield

INSTRUCTIONS = """\
Checks Kubernetes manifests against OPA/Rego policies. OPA makes every pass/fail decision, not you.
Typical flow: validate_manifest, then mutate_manifest, then resolve `needs_manual_fix` with the
user, then validate again. Status `nothing_checked` means no workload was found; it is not a pass.
Removing root, capabilities or host namespaces can break an app, so tell the user to test fixes.
"""
Manifest = Annotated[
    str, Field(description="Kubernetes YAML or JSON. Multiple documents are fine.")
]


def create_server(shield: RegoShield | None = None) -> MCPServer:
    shield = shield or RegoShield(Settings.from_env())
    server = MCPServer("regoshield", version=__version__, instructions=INSTRUCTIONS)

    def tool(open_world: bool = False) -> Callable:
        def register(fn: Callable[..., Awaitable[dict[str, Any]]]) -> Callable:
            @functools.wraps(fn)
            async def wrapper(*args: Any, **kwargs: Any) -> dict[str, Any]:
                try:
                    return await fn(*args, **kwargs)
                except RegoShieldError as exc:
                    raise ToolError(str(exc)) from exc

            hints = ToolAnnotations(read_only_hint=True, open_world_hint=open_world)
            return server.tool(annotations=hints)(wrapper)

        return register

    @tool()
    async def validate_manifest(manifest: Manifest) -> dict[str, Any]:
        """Check workloads for security violations. Returns rule IDs, severities and paths."""
        return await shield.validate(manifest)

    @tool()
    async def mutate_manifest(manifest: Manifest) -> dict[str, Any]:
        """Return a repaired manifest, the JSON Patch used, and what still needs a human.

        The result is re-checked by OPA. YAML comments are not preserved.
        """
        return await shield.mutate(manifest)

    @tool()
    async def detect_drift(
        baseline: Annotated[str, Field(description="The intended manifest, from Git.")],
        live: Annotated[str, Field(description="Output of `kubectl get ... -o yaml`.")],
    ) -> dict[str, Any]:
        """Compare Git with the live cluster and flag drift that weakens security."""
        return await shield.detect_drift(baseline, live)

    @tool(open_world=True)
    async def explain_violation(
        rule_id: Annotated[str, Field(description="Rule ID such as RS001.")],
        message: Annotated[str, Field(description="The violation message, for context.")] = "",
        language: Annotated[Literal["en", "te"], Field(description="English or Telugu.")] = "en",
    ) -> dict[str, Any]:
        """Explain a rule: why it matters and how to fix it."""
        return await shield.explain(rule_id, message, language)

    @tool(open_world=True)
    async def search_policy_kb(
        query: Annotated[str, Field(min_length=1, max_length=500)],
        limit: Annotated[int, Field(ge=1, le=10)] = 3,
    ) -> dict[str, Any]:
        """Search the policy knowledge base."""
        return await shield.rag.search(query, limit)

    @tool()
    async def test_policies() -> dict[str, Any]:
        """Strictly compile the loaded Rego policies and run their unit tests."""
        return await shield.opa.test_policies()

    return server


def main() -> None:
    try:
        create_server().run("stdio")
    except RegoShieldError as exc:
        raise SystemExit(f"error: {exc}") from exc


if __name__ == "__main__":
    main()
