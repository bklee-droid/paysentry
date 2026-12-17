"""Command line: `truststile signup` gets a free API key; `truststile status` shows tier and quota."""
from __future__ import annotations

import argparse
import asyncio
import os
import sys

from truststile.api import DEFAULT_URL, TrustApi


async def _signup(url: str, name: str | None) -> int:
    api = TrustApi(None, url)
    try:
        r = await api.create_key(name)
    except Exception as e:
        print(f"Could not create a key: {e}", file=sys.stderr)
        return 1
    finally:
        await api.aclose()
    print("Your TrustStile API key (shown only once, store it now):\n")
    print("   ", r["api_key"], "\n")
    print(f"Tier: {r.get('tier')}  |  {r.get('monthly_quota'):,} calls/month")
    print("Use it:  set the environment variable TRUSTSTILE_API_KEY, or TrustStile(api_key=...)")
    print("         macOS/Linux:  export TRUSTSTILE_API_KEY=...      Windows:  setx TRUSTSTILE_API_KEY ...")
    if r.get("upgrade"):
        print("\nTip:", r["upgrade"])
    return 0


async def _status(url: str) -> int:
    key = os.getenv("TRUSTSTILE_API_KEY")
    if not key:
        print("TRUSTSTILE_API_KEY is not set. Run `truststile signup` first.", file=sys.stderr)
        return 1
    api = TrustApi(key, url)
    try:
        print(await api.me())
    finally:
        await api.aclose()
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="truststile", description="TrustStile: guardrails for AI agent payments")
    p.add_argument("--url", default=os.getenv("TRUSTSTILE_API_URL", DEFAULT_URL), help="Trust API base URL")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("signup", help="get a free API key")
    s.add_argument("--name", help="label for the key, e.g. your project name")
    sub.add_parser("status", help="show tier, quota and contributor status")
    a = p.parse_args(argv)
    return asyncio.run(_signup(a.url, a.name) if a.cmd == "signup" else _status(a.url))


if __name__ == "__main__":
    raise SystemExit(main())
