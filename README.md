# RegoShield MCP

An [MCP](https://modelcontextprotocol.io) server that lets AI assistants check, repair and
drift-check Kubernetes manifests, with [Open Policy Agent](https://www.openpolicyagent.org) making
every decision.

An LLM can explain a finding, but it never decides whether a manifest is safe. That answer always
comes from tested Rego policies.

```
Claude Code / Cursor / any MCP client          regoshield CLI / CI
                 │                                      │
                 └───────────────► RegoShield ◄─────────┘
                                       │
          ┌────────────────────────────┼─────────────────────────────┐
          ▼                            ▼                             ▼
   OPA + policies/*.rego        Knowledge base (RAG)          LLM (optional)
   violations, JSON Patch       BM25 + optional embeddings    Groq, OpenAI, Gemini,
                                                              Ollama: explanations only
```

## Why

- **Drift that matters.** `detect_drift` compares Git with the live cluster and separates security
  regressions (someone made a container privileged) from routine changes (replica count).
- **Repairs that are proved.** `mutate_manifest` applies a JSON Patch written in Rego, then asks OPA
  again. Whatever still needs a human is listed, not hidden.
- **No false passes.** Unreadable workloads fail, and input with no workloads returns
  `nothing_checked` rather than `pass`.

## Quick start

You need Python 3.12+ and [OPA](https://www.openpolicyagent.org/docs/#running-opa) 1.0+ on your PATH.

```bash
git clone https://github.com/msharsha565-create/regoshield-mcp.git
cd regoshield-mcp
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

```bash
regoshield validate examples/insecure-deployment.yaml
regoshield fix examples/insecure-deployment.yaml > fixed.yaml
regoshield drift examples/secure-deployment.yaml examples/live-drifted.yaml
regoshield explain RS001
```

Exit codes are 0 (clean), 1 (problems found) and 2 (could not run), so it works as a CI gate. Add
`--json` for the full result. For real drift, pipe in the cluster state:

```bash
kubectl get deployment api -n shop -o yaml | regoshield drift deploy.yaml -
```

## Use it from Claude Code

```bash
claude mcp add regoshield -- "$PWD/.venv/bin/regoshield-mcp"
```

For other MCP clients, use the full path to the program:

```json
{"mcpServers": {"regoshield": {"command": "/full/path/regoshield-mcp/.venv/bin/regoshield-mcp"}}}
```

| Tool | What it does |
| --- | --- |
| `validate_manifest` | Lists violations with rule ID, severity and path |
| `mutate_manifest` | Returns a repaired manifest, the patch, and what needs a human |
| `detect_drift` | Compares Git with live and flags weakened security |
| `explain_violation` | Explains a rule in English or Telugu |
| `search_policy_kb` | Searches the knowledge base |
| `test_policies` | Compiles the policies and runs their unit tests |

All tools are read-only. RegoShield never writes files or touches a cluster.

## Rules

| ID | Finding | Severity | Auto-fix |
| --- | --- | --- | --- |
| RS000 | Workload cannot be checked | high | no |
| RS001 | Privileged container | high | yes |
| RS002 | Runs as root | high | yes |
| RS003 | Non-root not enforced | medium | yes |
| RS004 | Privilege escalation allowed | high | yes |
| RS005 | Capabilities not dropped | medium | yes |
| RS006 | Dangerous capability added | high | yes |
| RS007 | Host namespace shared | high | yes |
| RS008 | `hostPath` volume | high | no |
| RS009 | Unpinned image | medium | no |
| RS010 | Missing CPU or memory limit | medium | no |
| RS011 | Seccomp profile missing | medium | yes |

**Test repaired manifests before you deploy them.** An app that really needs root, a capability or
the host network will break when it is removed.

To add rules, put a `.rego` file in `policies/` that defines more `violations` in
`package regoshield.validation`, or point `REGOSHIELD_POLICY_DIR` at your own copy of the folder.

## Optional settings

Copy `.env.example` to `.env`. Every setting is optional. `.env` is read from the working directory;
MCP clients often start servers elsewhere, so set the variables in the client's `env` block there.

- **LLM:** any OpenAI-compatible API. Without one, explanations come from the knowledge base in
  English. Telugu needs an LLM.
- **Semantic search:** set `EMBEDDING_MODEL` to combine embeddings with keyword search.
- **OPA server:** set `OPA_URL` to use a server started with
  `opa run --server --addr localhost:8181 ./policies`.

**What leaves your machine:** with an LLM configured, only the rule text, the violation message (which
can include container, image and volume names) and search queries are sent. Manifests are not.

## Development

```bash
opa test ./policies -v
ruff check .
pytest
```

`pytest -m live` also calls the LLM provider set in your environment.

## Limits

- Covers built-in workloads: Pod, Deployment, StatefulSet, DaemonSet, ReplicaSet,
  ReplicationController, Job and CronJob. Custom resources are listed under `not_checked`.
- Covers the main Pod Security Standards "Restricted" controls, not all of them.
- Linux containers only. Windows pods will get findings that do not apply.
- `fix` does not keep YAML comments.
- Drift is a one-time comparison, not a continuous monitor. Values that Kubernetes writes in a
  different form (`1000m` and `1`) show up as changes.
- It does not block anything in the cluster. Pair it with Gatekeeper, Kyverno or a
  ValidatingAdmissionPolicy.

## License

Apache-2.0
