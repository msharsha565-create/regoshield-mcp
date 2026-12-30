"""Compare what Git says with what the cluster runs, and spot weakened security."""

from typing import Any

from .errors import RegoShieldError
from .manifests import resource_id

# Written by the API server or controllers, so never real drift.
_SERVER_METADATA = {
    "creationTimestamp",
    "generation",
    "managedFields",
    "resourceVersion",
    "selfLink",
    "uid",
}
_SERVER_ANNOTATIONS = {
    "deployment.kubernetes.io/revision",
    "kubectl.kubernetes.io/last-applied-configuration",
}
_MISSING = object()


def index(docs: list[dict[str, Any]], label: str) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    for doc in docs:
        key = f"{str(doc.get('apiVersion', '')).rpartition('/')[0]}|{resource_id(doc)}"
        if key in found:
            raise RegoShieldError(f"The {label} manifest defines {resource_id(doc)} twice")
        found[key] = doc
    return found


def diff(baseline: dict[str, Any], live: dict[str, Any]) -> dict[str, list[dict[str, Any]]]:
    """Field-level differences. `added` is separate because API defaults land there."""
    old, new = _flatten(_clean(baseline)), _flatten(_clean(live))
    result: dict[str, list[dict[str, Any]]] = {"changed": [], "removed": [], "added": []}
    for path in sorted(old.keys() | new.keys()):
        before, after = old.get(path, _MISSING), new.get(path, _MISSING)
        if before is _MISSING:
            # A new leaf under something that was an empty object is still only an addition.
            result["added"].append({"path": path, "live": after})
        elif after is _MISSING:
            if before not in ({}, []):
                result["removed"].append({"path": path, "baseline": before})
        elif before != after:
            result["changed"].append({"path": path, "baseline": before, "live": after})
    return result


def new_violations(
    baseline: list[dict[str, Any]], live: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Violations present live but not in Git. Messages name the container, not its index."""
    known = {(v["id"], v["message"]) for v in baseline}
    return [v for v in live if (v["id"], v["message"]) not in known]


def _clean(doc: dict[str, Any]) -> dict[str, Any]:
    cleaned = {k: v for k, v in doc.items() if k != "status"}
    meta = doc.get("metadata")
    if isinstance(meta, dict):
        meta = {k: v for k, v in meta.items() if k not in _SERVER_METADATA}
        if meta.get("namespace") == "default":
            del meta["namespace"]
        if isinstance(meta.get("annotations"), dict):
            meta["annotations"] = {
                k: v for k, v in meta["annotations"].items() if k not in _SERVER_ANNOTATIONS
            }
        cleaned["metadata"] = meta
    return cleaned


def _flatten(node: Any, path: str = "") -> dict[str, Any]:
    if isinstance(node, dict) and node:
        items = [(str(k).replace("~", "~0").replace("/", "~1"), v) for k, v in node.items()]
    elif isinstance(node, list) and node:
        names = [i.get("name") if isinstance(i, dict) else None for i in node]
        # Match named items (containers, env, volumes) by name, so reordering is not drift.
        if all(isinstance(n, str) for n in names) and len(set(names)) == len(names):
            items = [(f"[name={n}]", i) for n, i in zip(names, node, strict=True)]
        else:
            items = [(str(i), v) for i, v in enumerate(node)]
    else:
        return {path or "/": node}
    flat: dict[str, Any] = {}
    for key, value in items:
        flat.update(_flatten(value, f"{path}/{key}"))
    return flat
