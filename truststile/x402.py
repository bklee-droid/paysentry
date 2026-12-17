"""Read x402 payment headers. No signing here: TrustStile never touches keys.

x402 v2 (current):  402 + `PAYMENT-REQUIRED`  -> client retries with
                    `PAYMENT-SIGNATURE` -> response carries `PAYMENT-RESPONSE`.
x402 v1 (older):    402 JSON body with `accepts`, retry with `X-PAYMENT`,
                    response header `X-PAYMENT-RESPONSE`.
Both are base64-encoded JSON. Amounts are in the token's smallest unit.
"""
from __future__ import annotations

import base64
import json
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

# Known stablecoins: (CAIP-2 network, contract lowercased) -> decimals
KNOWN_ASSETS = {
    ("eip155:8453", "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"): 6,    # USDC Base
    ("eip155:84532", "0x036cbd53842c5426634e7929541ec2318f3dcf7e"): 6,   # USDC Base Sepolia
    ("eip155:1", "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"): 6,       # USDC Ethereum
}
V1_NETWORKS = {"base": "eip155:8453", "base-sepolia": "eip155:84532", "ethereum": "eip155:1"}
REQ_HEADERS = ("payment-required",)
SIG_HEADERS = ("payment-signature", "x-payment")
RESP_HEADERS = ("payment-response", "x-payment-response")


@dataclass
class Requirement:
    scheme: str
    network: str          # CAIP-2, e.g. eip155:8453
    pay_to: str
    asset: str
    amount: Decimal       # human units (1.5 = 1.5 USDC); None-safe: 0 if unknown
    amount_known: bool
    resource: str | None

    @property
    def target(self) -> str:
        """CAIP-10 id the Trust API understands."""
        return f"{self.network}:{self.pay_to}"


def b64json(value: str) -> dict[str, Any]:
    raw = value.strip()
    raw += "=" * (-len(raw) % 4)
    return json.loads(base64.b64decode(raw))


def _amount(item: dict, network: str) -> tuple[Decimal, bool]:
    atomic = item.get("amount", item.get("maxAmountRequired"))
    asset = str(item.get("asset") or "").lower()
    dec = KNOWN_ASSETS.get((network, asset))
    if dec is None:
        dec = (item.get("extra") or {}).get("decimals")
    if atomic is None or dec is None:
        return Decimal(0), False
    return Decimal(str(atomic)) / (Decimal(10) ** int(dec)), True


def parse_requirements(payload: dict[str, Any], url: str | None = None) -> list[Requirement]:
    resource = (payload.get("resource") or {}).get("url") if isinstance(payload.get("resource"), dict) else None
    out = []
    for item in payload.get("accepts") or []:
        net = str(item.get("network") or "")
        net = V1_NETWORKS.get(net, net)
        amt, known = _amount(item, net)
        out.append(Requirement(
            scheme=str(item.get("scheme") or ""), network=net,
            pay_to=str(item.get("payTo") or "").lower(), asset=str(item.get("asset") or "").lower(),
            amount=amt, amount_known=known,
            resource=item.get("resource") or resource or url))
    return out


def requirements_from_response(headers, body: bytes | None, url: str | None) -> list[Requirement]:
    for h in REQ_HEADERS:
        if h in headers:
            return parse_requirements(b64json(headers[h]), url)
    if body:                                              # v1: JSON body
        try:
            return parse_requirements(json.loads(body), url)
        except ValueError:
            return []
    return []


def settlement(headers) -> dict[str, Any] | None:
    """{'success': bool, 'transaction': '0x..', 'network': 'eip155:8453', 'payer': '0x..'}"""
    for h in RESP_HEADERS:
        if h in headers:
            try:
                d = b64json(headers[h])
            except ValueError:
                return None
            net = str(d.get("network") or "")
            d["network"] = V1_NETWORKS.get(net, net)
            return d
    return None


def is_paid_request(headers) -> bool:
    return any(h in headers for h in SIG_HEADERS)
