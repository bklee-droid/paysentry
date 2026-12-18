# TrustStile

[![PyPI](https://img.shields.io/pypi/v/truststile.svg)](https://pypi.org/project/truststile/) [![Python](https://img.shields.io/pypi/pyversions/truststile.svg)](https://pypi.org/project/truststile/) [![tests](https://github.com/bklee-droid/truststile/actions/workflows/tests.yml/badge.svg)](https://github.com/bklee-droid/truststile/actions/workflows/tests.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Spending guardrails and pre-payment risk checks for AI agents.** Works with x402 in one line.

![TrustStile demo: pays an established wallet, allows a new wallet only small payments, blocks a token contract, your blocklist and over-limit payments](docs/demo.gif)

<sub>Real output of `examples/demo_agent.py` against the hosted Trust API (Dec 2026). Each risk check is one HTTPS call; latency depends on your distance to the server.</sub>

Your agent can pay. TrustStile decides *whether it should*:

1. **Your blocklist**: never pay these wallets or domains.
2. **Spending limits**: per payment, per day, and per counterparty per day.
3. **Your allowlist**: known partners skip the risk check (limits still apply).
4. **Risk check** (Trust API): official sanctions lists, the U.S. OFAC SDN and the UK Sanctions List (refreshed daily; a listed payee is always blocked), security blacklists, wallet and domain age, a community blocklist from other TrustStile users, and payee-swap detection. A payee that is just **new** (no red flags) is not blocked: it gets small payments only.
5. **Failure mode**: if the risk service is down, small payments pass and big ones stop. You set the line.

Steps 1–3 run locally and work with no server at all.

## Quick start

```bash
pip install truststile
truststile signup          # free API key, shown once
```

Set the key as `TRUSTSTILE_API_KEY` (or pass `api_key=`). No key? Steps 1–3 still work, and the risk check runs anonymously with a lower rate limit.

```python
import asyncio
from truststile import TrustStile, Policy

async def main():
    sentry = TrustStile(policy=Policy(max_per_payment=2, daily_limit=20))
    d = await sentry.check("eip155:8453:0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913", amount=1.0)
    print(d.allowed, d.status, d.score, d.reasons)
    await sentry.aclose()

asyncio.run(main())
```

> Formerly `paysentry` (renamed in 0.2.0 to avoid a clash with an unrelated project). `pip install truststile`.

## Demo

`examples/demo_agent.py` needs no wallet and no key: it asks the Trust API about a few real Base payees and prints PAY or BLOCK. With `--pay URL` and a test wallet it makes a real x402 payment on Base Sepolia through TrustStile.

## x402 in one line

```python
import httpx
from truststile import TrustStile, Policy

sentry = TrustStile(api_key="YOUR_KEY", policy=Policy(max_per_payment=2, daily_limit=20))

# Give your x402 client an HTTP client that runs through TrustStile:
http = httpx.AsyncClient(transport=sentry.transport())
```

With the official `x402` Python SDK (v2), put its transport on top of TrustStile's:

```python
from x402 import x402Client
from x402.http.clients.httpx import x402AsyncTransport
from x402.mechanisms.evm.exact import ExactEvmClientScheme

pay = x402Client()
pay.register("eip155:8453", ExactEvmClientScheme(account))   # your eth_account signer
agent = httpx.AsyncClient(transport=x402AsyncTransport(pay, transport=sentry.transport()))
r = await agent.get("https://api.example.com/paid")         # checked, then paid
```

Tested end to end on Base Sepolia with the x402.org facilitator (try it with `examples/demo_agent.py --pay URL`).

TrustStile sees the `402 Payment Required` before your x402 client signs anything. If the payee fails a check, it raises `TrustStileBlocked`, and no signature or money moves. When a payment settles, it records the spend against your limits and, if you opt in, reports the result.

TrustStile never touches private keys. It only reads the x402 headers: `PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE` and `PAYMENT-RESPONSE`. It also reads the v1 `X-PAYMENT` headers.

## New payees: small payments, not a hard block

Many honest x402 sellers start with a brand-new wallet. When the Trust API says a payee is low only because it is **new** (no blacklist hit, no blocks, no payee swap), TrustStile lets small payments through:

```python
Policy(new_payee_max_amount=2.0,   # per payment (default 2)
       new_payee_daily=10.0)       # per new payee per day (default 10)
```

Anything with a real red flag is still blocked, whatever the amount. As the payee builds a history, it stops being "new".

## Wrongly flagged? Appeal

Every risk answer and every `TrustStileBlocked` error carries an `appeal_url`. If you run a service that was flagged by mistake, [open an appeal](https://github.com/bklee-droid/truststile/issues/new?template=appeal.yml). See [APPEALS.md](APPEALS.md) for what to include and what happens next.

## Manual check (any payment rail)

```python
d = await sentry.check("eip155:8453:0xSeller...", amount=1.5, resource="https://api.example.com/data")
if not d.allowed:
    print(d.reasons)        # e.g. ['status BLOCKLISTED', 'blocked by 4 independent developers ...']
else:
    ...pay...
    sentry.record_payment("0xSeller...", 1.5, tx="0x...")
```

Use `await sentry.guard(...)` to raise `TrustStileBlocked` instead of returning a decision.

## Blocklist sharing

```python
await sentry.block("0xScammer...", reason="never delivered", related=["https://scam-shop.xyz/api"])
```

The address is blocked for your agent right away. With `share_blocklist=True` (the default), it is also shared as one anonymous vote:

- One developer's vote is a **warning** for everyone.
- Several independent developers make it an **ecosystem blocklist** entry.
- Through `related`, the wallet's domains and endpoints are linked, so a scammer who moves to a new domain is still caught.

## Telemetry: opt in, and what you get

`telemetry="off"` is the default. When you turn it on, TrustStile reports each settled x402 payment (payer, payee, tx hash, outcome, resource URL). The server re-checks every report on-chain before it counts.

| | Telemetry off | Telemetry on (contributor) |
|---|---|---|
| Monthly calls | 1,000 | **50,000** |
| Spending limits, lists, security blacklists | ✓ | ✓ |
| Community blocklist (direct) | ✓ | ✓ |
| Entity graph: linked wallets and domains, serial-scammer chains | – | ✓ |
| Anomaly detection (payee swapped on a known service) | – | ✓ |

`telemetry="hashed"` sends hashed payee and payer, a coarse amount bucket, and the outcome. It sends no tx hash, no exact amount and no URL. Be aware that a hash of a public address is pseudonymous, not anonymous. Hashed reports can't be verified on-chain, so they never change anyone's score. They count toward contributor status at 20 reports per 30 days.

Check your status with `await sentry.status()`.

## What the risk check sends

Each risk check sends the payee address and, by default, the API URL you are paying (used for domain age, the entity graph and payee-swap detection). To keep URLs private, set `Policy(send_resource=False)`; those URL-based checks are then skipped.

## Free tier, contributors and vote protection

| | Free key | Contributor (telemetry on) |
|---|---|---|
| Calls per month | 1,000 | 50,000 |
| Blocklist vote | a **warning** for others | counts toward an **ecosystem block** |

Anyone can create free keys, so free-key votes can never take a payee down on their own. An ecosystem block needs at least two contributors, which means developers who reported real, on-chain-verified payments.

## The hosted Trust API

`truststile` talks to the hosted Trust API by default. You can point it elsewhere with `TRUSTSTILE_API_URL` or `base_url=`. The service is in alpha: scores are risk signals, not guarantees. Keep your own limits on, and treat a decision as advice your agent follows.

## Notes

- Limits are kept in memory. Pass `ledger_path="spend.json"` to keep them across restarts.
- If any payee option in a 402 fails a check, the request is stopped. TrustStile puts money first.
- Two concurrent payments can both pass a daily-limit check. Serialize payments if you need a hard cap.
