#!/usr/bin/env python3
"""Summarize the relay usage log; with --write PATH, write the submission usage.json.

usage.json follows the layout the kickoff harness reads: {"workspace", "sessions",
"models": {model: {input, cache_write, cache_read, output, first, last, sessions}}}.
Here a session is counted as one relay response, since the seats run through an
OpenAI-compatible relay whose responses report usage per request.
"""
from __future__ import annotations

import argparse
import json
import pathlib


def load(path: str) -> list[dict]:
    rows = []
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        rows.append(json.loads(line))
                    except json.JSONDecodeError:
                        pass
    except FileNotFoundError:
        pass
    return rows


def aggregate(rows: list[dict]) -> dict:
    models: dict[str, dict] = {}
    for row in rows:
        model = row.get("model") or "unknown"
        entry = models.setdefault(
            model,
            {"input": 0, "cache_write": 0, "cache_read": 0, "output": 0,
             "first": row.get("ts", ""), "last": row.get("ts", ""), "sessions": 0, "calls": 0},
        )
        prompt = int(row.get("prompt_tokens") or 0)
        cached = int(row.get("cached_tokens") or 0)
        entry["input"] += max(prompt - cached, 0)
        entry["cache_read"] += cached
        entry["output"] += int(row.get("completion_tokens") or 0)
        entry["sessions"] += 1
        entry["calls"] += 1
        ts = row.get("ts", "")
        if ts:
            entry["first"] = min(entry["first"], ts) if entry["first"] else ts
            entry["last"] = max(entry["last"], ts) if entry["last"] else ts
    return models


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("log")
    parser.add_argument("--write", help="write usage.json to this path")
    parser.add_argument("--workspace", default="")
    args = parser.parse_args()
    rows = load(args.log)
    models = aggregate(rows)
    tot_in = sum(m["input"] for m in models.values())
    tot_cache = sum(m["cache_read"] for m in models.values())
    tot_out = sum(m["output"] for m in models.values())
    print(f"relay calls: {len(rows)}  input {tot_in:,}  cache_read {tot_cache:,}  output {tot_out:,}")
    for name, m in sorted(models.items()):
        print(f"  {name}: calls {m['calls']} input {m['input']:,} cache_read {m['cache_read']:,} output {m['output']:,}")
    if args.write:
        doc = {"workspace": args.workspace, "sessions": len(rows), "models": models}
        pathlib.Path(args.write).write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {args.write}")


if __name__ == "__main__":
    main()
