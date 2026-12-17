"""TrustStile demo agent: decide BEFORE you pay.

Zero setup (no wallet, no key):
    pip install truststile
    python demo_agent.py

It asks "should my agent pay this payee?" for a few real Base mainnet addresses and
prints the decision. Nothing is signed and no money moves.

Real x402 payment on Base Sepolia (test money), through TrustStile:
    pip install "truststile[x402]"
    set BUYER_PRIVATE_KEY=0x...   (a TEST wallet with faucet USDC from https://faucet.circle.com)
    python demo_agent.py --pay https://your-x402-endpoint/paid
"""
from __future__ import annotations

import argparse
import asyncio
import os
import secrets

from truststile import TrustStile, TrustStileBlocked, Policy

USDC_BASE = "eip155:8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"     # a contract, not a person
VITALIK = "eip155:8453:0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"        # old, active wallet
FRESH = f"eip155:8453:0x{secrets.token_hex(20)}"                          # brand-new, never used


def show(label: str, d) -> None:
    verdict = "PAY  " if d.allowed else "BLOCK"
    print(f"[{verdict}] {label:<28} score={d.score!s:>4}  status={d.status or '-':<11} via {d.source}")
    for why in d.reasons[:3]:
        print(f"          - {why}")


async def checks(sentry: TrustStile) -> None:
    print("Should my agent pay these payees 1.50 USDC?\n")
    for label, target in (("old, active wallet", VITALIK), ("brand-new wallet", FRESH),
                          ("token contract", USDC_BASE)):
        show(label, await sentry.check(target, amount=1.5))
    print()
    await sentry.block(FRESH, reason="demo: never delivered")          # your own blocklist (shared as 1 vote)
    show("brand-new wallet, blocked", await sentry.check(FRESH, amount=1.5))
    show("too big for my limits", await sentry.check(VITALIK, amount=50))


async def pay(sentry: TrustStile, url: str) -> None:
    import httpx
    from eth_account import Account
    from x402 import x402Client
    from x402.http.clients.httpx import x402AsyncTransport
    from x402.mechanisms.evm.exact import ExactEvmClientScheme

    pay_client = x402Client()
    pay_client.register("eip155:*", ExactEvmClientScheme(Account.from_key(os.environ["BUYER_PRIVATE_KEY"])))
    # The one line that matters: the x402 transport runs ON TOP of TrustStile's transport.
    async with httpx.AsyncClient(transport=x402AsyncTransport(pay_client, transport=sentry.transport()),
                                 timeout=60) as agent:
        try:
            r = await agent.get(url)
        except TrustStileBlocked as e:
            show("x402 payee", e.decision)
            print("          -> nothing was signed, no money moved")
            return
    print("HTTP", r.status_code, r.text[:300])


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pay", metavar="URL", help="pay an x402 endpoint through TrustStile")
    a = ap.parse_args()
    sentry = TrustStile(policy=Policy(max_per_payment=5, daily_limit=20), share_blocklist=False)
    try:
        await (pay(sentry, a.pay) if a.pay else checks(sentry))
    finally:
        await sentry.aclose()


if __name__ == "__main__":
    asyncio.run(main())
