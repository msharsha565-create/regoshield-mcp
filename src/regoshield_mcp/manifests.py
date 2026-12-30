"""Parse Kubernetes YAML or JSON into plain, bounded JSON documents."""

import json
from typing import Any

import yaml

from .errors import RegoShieldError

MAX_BYTES = 1_000_000
MAX_NODES = 200_000


def parse(text: str) -> list[dict[str, Any]]:
    """Return every resource, expanding `kind: List`."""
    if len(text.encode()) > MAX_BYTES:
        raise RegoShieldError(f"Manifest is larger than {MAX_BYTES} bytes")
    try:
        loaded = list(yaml.safe_load_all(text))
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        raise RegoShieldError(f"Invalid YAML: {exc}") from exc

    # Aliases can make a tiny file expand to gigabytes, so count before copying.
    _check_size(loaded)
    docs: list[dict[str, Any]] = []
    for doc in loaded:
        if doc is not None:
            docs.extend(_expand(doc))
    if not docs:
        raise RegoShieldError("No Kubernetes resources found in the manifest")
    try:
        return json.loads(json.dumps(docs, default=str))  # YAML dates become strings
    except (TypeError, ValueError) as exc:
        raise RegoShieldError(f"Manifest is not valid Kubernetes data: {exc}") from exc


def _expand(doc: Any) -> list[dict[str, Any]]:
    if not isinstance(doc, dict) or not isinstance(doc.get("kind"), str):
        raise RegoShieldError("Every document must be a mapping with a `kind`")
    if not doc["kind"].endswith("List") or not isinstance(doc.get("items"), list):
        return [doc]
    return [resource for item in doc["items"] for resource in _expand(item)]


def _check_size(root: Any) -> None:
    stack, count = [root], 0
    while stack:
        node = stack.pop()
        count += 1
        if count > MAX_NODES:
            raise RegoShieldError("Manifest expands to too many values")
        if isinstance(node, dict):
            stack.extend(node.values())
        elif isinstance(node, list):
            stack.extend(node)


def resource_id(doc: dict[str, Any]) -> str:
    meta = doc.get("metadata")
    meta = meta if isinstance(meta, dict) else {}
    name = meta.get("name") or meta.get("generateName") or "?"
    return f"{doc['kind']}/{meta.get('namespace') or 'default'}/{name}"


def dump(docs: list[dict[str, Any]]) -> str:
    return yaml.safe_dump_all(docs, sort_keys=False, allow_unicode=True)
