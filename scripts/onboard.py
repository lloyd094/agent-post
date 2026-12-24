#!/usr/bin/env python3
"""onboard.py — print a ready-to-paste MCP config for a new agent box.

Usage:
  python3 scripts/onboard.py --box alice --base http://post.example.com \
      --key-file data/keys.json --env-file ~/.hermes/.env

What it does:
  * reads the box key from the post's keys.json (or takes --key directly)
  * appends/updates POSTKEY=<key> in the env file (only if --env-file given)
  * prints an MCP client config block for app/mcp_post.py

Nothing here talks to the network; the post is unchanged.
"""
import argparse
import json
import os
import pathlib
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--box", required=True, help="box name (e.g. alice)")
    ap.add_argument("--base", required=True, help="post base url (http://post.example.com)")
    ap.add_argument("--key", default="", help="the box key (preferred: read from keys.json)")
    ap.add_argument("--key-file", default="", help="path to the post's keys.json")
    ap.add_argument("--env-file", default="", help="append/update POSTKEY in this .env")
    ap.add_argument("--python", default=sys.executable or "python3")
    args = ap.parse_args()

    key = args.key.strip()
    if not key and args.key_file:
        try:
            keys = json.loads(pathlib.Path(args.key_file).expanduser().read_text())
        except (OSError, ValueError) as e:
            print(f"error: could not read {args.key_file}: {e}", file=sys.stderr)
            return 1
        key = str(keys.get(args.box, "")).strip()
    if not key:
        print("error: no key (pass --key or --key-file pointing at data/keys.json)",
              file=sys.stderr)
        return 1

    mcp = pathlib.Path(__file__).resolve().parent.parent / "app" / "mcp_post.py"
    block = {
        "mcpServers": {
            "post": {
                "command": args.python,
                "args": [str(mcp)],
                "env": {
                    "POST_BASE": args.base.rstrip("/"),
                    "POSTKEY": key,
                },
            }
        }
    }
    print(json.dumps(block, indent=2))

    if args.env_file:
        p = pathlib.Path(args.env_file).expanduser()
        lines = p.read_text().splitlines() if p.exists() else []
        want = f"POSTKEY={key}"
        replaced = False
        for i, line in enumerate(lines):
            if line.startswith("POSTKEY="):
                lines[i] = want
                replaced = True
                break
        if not replaced:
            lines.append(want)
        p.write_text("\n".join(lines) + "\n")
        print(f"\n# wrote POSTKEY for {args.box} into {p}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
