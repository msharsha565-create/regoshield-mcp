"""Command line. Exit codes: 0 = clean, 1 = problems found, 2 = could not run."""

import argparse
import asyncio
import json
import sys
from pathlib import Path
from typing import Any

from . import __version__
from .config import Settings
from .errors import RegoShieldError
from .service import LANGUAGES, RegoShield


def _read(path: str) -> str:
    try:
        return sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise RegoShieldError(f"Cannot read {path}: {exc}") from exc


def _line(v: dict[str, Any], resource: str) -> str:
    return f"  {v['severity'].upper():<6} {v['id']}  {resource}  {v['message']}"


async def _run(args: argparse.Namespace) -> int:
    shield = RegoShield(Settings.from_env())
    as_json = getattr(args, "json", False)

    if args.command == "validate":
        result = await shield.validate(_read(args.file))
        if not as_json:
            for r in result["resources"]:
                for v in r["violations"]:
                    print(_line(v, r["resource"]))
            s = result["summary"]
            print(f"{s['status']}: {s['violations']} violation(s) in {s['checked']} workload(s)")
        code = int(result["summary"]["status"] == "fail")
    elif args.command == "fix":
        result = await shield.mutate(_read(args.file))
        if not as_json:
            print(result["manifest"], end="")
            before, after = result["before"]["violations"], result["after"]["violations"]
            print(f"{before} violation(s) before, {after} left", file=sys.stderr)
            for v in result["needs_manual_fix"]:
                print(_line(v, v["resource"]), file=sys.stderr)
        code = int(bool(result["needs_manual_fix"]))
    elif args.command == "drift":
        result = await shield.detect_drift(_read(args.baseline), _read(args.live))
        if not as_json:
            for v in result["security_regressions"]:
                print(_line(v, v["resource"]))
            for d in result["drifted"]:
                for c in d["changed"]:
                    old, new = json.dumps(c["baseline"]), json.dumps(c["live"])
                    print(f"  CHANGED {d['resource']} {c['path']}: {old} -> {new}")
                for c in d["removed"]:
                    print(f"  REMOVED {d['resource']} {c['path']}")
                if d["added"]:
                    print(f"  ADDED   {d['resource']}: {len(d['added'])} field(s), see --json")
            for name in result["missing_from_live"]:
                print(f"  MISSING {name}")
            for name in result["not_in_baseline"]:
                print(f"  EXTRA   {name}")
            print(result["status"])
        code = int(result["status"] in {"security_regression", "drifted"})
    elif args.command == "explain":
        result = await shield.explain(args.rule, language=args.lang)
        if not as_json:
            print(f"{result['title']}\n\n{result['explanation']}")
            if "warning" in result:
                print(f"warning: {result['warning']}", file=sys.stderr)
        code = 0
    elif args.command == "search":
        result = await shield.rag.search(args.query)
        if not as_json:
            print("\n\n".join(f"{r['title']}\n{r['text']}" for r in result["results"]))
        code = 0
    else:
        result = await shield.opa.test_policies()
        if not as_json:
            print(result["output"])
        code = int(not result["passed"])

    if as_json:
        print(json.dumps(result, indent=2, ensure_ascii=False))
    return code


def main() -> None:
    parser = argparse.ArgumentParser(prog="regoshield", description=__doc__)
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    def add(name: str, text: str) -> argparse.ArgumentParser:
        command = commands.add_parser(name, help=text)
        command.add_argument("--json", action="store_true", help="print the full result as JSON")
        return command

    add("validate", "check a manifest").add_argument("file", help="path, or - for stdin")
    add("fix", "print a repaired manifest").add_argument("file", help="path, or - for stdin")
    compare = add("drift", "compare Git with the live cluster")
    compare.add_argument("baseline")
    compare.add_argument("live", help="path, or - for stdin")
    explain = add("explain", "explain a rule")
    explain.add_argument("rule")
    explain.add_argument("--lang", choices=sorted(LANGUAGES), default="en")
    add("search", "search the knowledge base").add_argument("query")
    add("test-policies", "compile the policies and run their tests")

    args = parser.parse_args()
    try:
        raise SystemExit(asyncio.run(_run(args)))
    except RegoShieldError as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
