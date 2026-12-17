"""TrustStile: guardrails in front of an agent's payments.

    sentry = TrustStile(api_key="...", policy=Policy(daily_limit=20))
    decision = await sentry.check("eip155:8453:0xSeller", amount=1.5, resource="https://api.x.com/data")

    # x402: one line, wrap the HTTP transport your x402 client uses
    http = httpx.AsyncClient(transport=sentry.transport())

Order of checks (first "no" wins):
  1. your blocklist          4. Trust API risk (score, status, anomalies)
  2. spending limits         5. API down? small payments pass, big ones stop
  3. your allowlist (skips 4)
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import logging
from dataclasses import dataclass, field
from typing import Any, Literal
from urllib.parse import urlparse

import httpx

from truststile.api import DEFAULT_URL, TrustApi
from truststile.ledger import Ledger
from truststile.policy import Policy, _norm
from truststile import x402

log = logging.getLogger("truststile")
__version__ = "0.2.0"
CAIP_TO_CHAIN = {"eip155:8453": "base", "eip155:84532": "base-sepolia", "eip155:1": "ethereum"}
BUCKETS = [(1, "<1"), (10, "1-10"), (100, "10-100"), (1000, "100-1k"), (10_000, "1k-10k")]


@dataclass
class Decision:
    allowed: bool
    target: str
    amount: float
    source: str                     # blocklist | limits | allowlist | trust_api | fail_open | fail_closed | local_only
    reasons: list[str] = field(default_factory=list)
    score: int | None = None
    status: str | None = None
    raw: dict[str, Any] | None = None
    appeal_url: str | None = None   # where a wrongly flagged payee can appeal


class TrustStileBlocked(Exception):
    def __init__(self, decision: Decision):
        self.decision = decision
        msg = f"TrustStile blocked payment to {decision.target}: {'; '.join(decision.reasons)}"
        if decision.appeal_url:
            msg += f" (payee can appeal: {decision.appeal_url})"
        super().__init__(msg)


def subject_hash(chain: str | None, address: str) -> str:
    """Same rule as the server: pseudonymous, NOT anonymous (public addresses can be enumerated)."""
    return hashlib.sha256(f"trustapi/v1|{chain or ''}|{address.strip().lower()}".encode()).hexdigest()


def amount_bucket(v: float) -> str:
    return next((label for limit, label in BUCKETS if v < limit), "10k+")


def _domain(resource: str | None) -> str | None:
    if not resource:
        return None
    host = (urlparse(resource if "://" in resource else f"https://{resource}").hostname or "").lower()
    parts = host.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else host or None


class TrustStile:
    def __init__(self, api_key: str | None = None, *, base_url: str | None = DEFAULT_URL,
                 policy: Policy | None = None,
                 telemetry: Literal["off", "full", "hashed"] = "off",
                 share_blocklist: bool = True, ledger_path: str | None = None,
                 http: httpx.AsyncClient | None = None):
        api_key = api_key or os.getenv("TRUSTSTILE_API_KEY") or os.getenv("PAYSENTRY_API_KEY") or None
        if base_url == DEFAULT_URL:
            base_url = os.getenv("TRUSTSTILE_API_URL") or os.getenv("PAYSENTRY_API_URL") or base_url
        self.policy = (policy or Policy()).normalized()
        self.api = TrustApi(api_key, base_url, http=http) if base_url else None
        self.api_key = api_key
        self.telemetry = telemetry
        self.share_blocklist = share_blocklist
        self.ledger = Ledger(ledger_path)
        self.last_error: str | None = None
        self.last_report: dict[str, Any] | None = None
        self.last_decision: Decision | None = None
        self._tasks: set[asyncio.Task] = set()

    # ---------------------------------------------------------------- checks
    async def check(self, target: str, amount: float = 0.0, resource: str | None = None) -> Decision:
        t = _norm(target)
        addr = t.split(":")[-1]
        dom = _domain(resource)
        p = self.policy
        amount = float(amount or 0)

        hit = next((x for x in (t, addr, dom) if x and x in p.block), None)
        if hit:
            return Decision(False, t, amount, "blocklist", [f"{hit} is on your blocklist"])

        why = []
        if p.max_per_payment is not None and amount > p.max_per_payment:
            why.append(f"amount {amount} exceeds max_per_payment {p.max_per_payment}")
        if p.daily_limit is not None and self.ledger.spent_today() + amount > p.daily_limit:
            why.append(f"daily_limit {p.daily_limit} would be exceeded (spent today {self.ledger.spent_today():.2f})")
        if p.per_counterparty_daily is not None and self.ledger.spent_today(addr) + amount > p.per_counterparty_daily:
            why.append(f"per_counterparty_daily {p.per_counterparty_daily} would be exceeded for {addr}")
        if why:
            return Decision(False, t, amount, "limits", why)

        if any(x and x in p.allow for x in (t, addr, dom)):
            return Decision(True, t, amount, "allowlist", ["on your allowlist"])

        if not self.api:
            return Decision(True, t, amount, "local_only", ["no Trust API configured: limits only"])
        try:
            r = await self.api.score(t, resource if p.send_resource else None)
        except Exception as e:                    # network, 5xx, quota (429)...
            self.last_error = f"{type(e).__name__}: {e}"[:200]
            if amount < p.fail_open_below:
                return Decision(True, t, amount, "fail_open", [f"risk check unavailable; small amount allowed ({self.last_error})"])
            return Decision(False, t, amount, "fail_closed", [f"risk check unavailable; amount too large to risk ({self.last_error})"])

        ts = r.get("trust_score") or {}
        score, status = ts.get("score"), r.get("overall_status")
        reasons = [x.get("reason", "") for x in ts.get("reasons", []) if (x.get("delta") or 0) < 0 or "cap" in x]
        anomaly = bool((ts.get("signals") or {}).get("anomaly_payto_changed"))
        deny = []
        if status in p.deny_statuses:
            deny.append(f"status {status}")
        if score is not None and score < p.min_score:
            deny.append(f"score {score} < min_score {p.min_score}")
        if anomaly:
            deny.append("payee wallet differs from the one this service normally uses")

        # New payee, no red flags: small payments instead of a hard block.
        new_payee = r.get("new_payee")
        if new_payee is None:                          # older servers: UNKNOWN means "nothing known yet"
            new_payee = status == "UNKNOWN"
        if (deny or status == "UNKNOWN") and new_payee and status != "BLOCKLISTED" \
                and not r.get("hard_flags") and not anomaly:
            spent = self.ledger.spent_today(addr)
            if amount <= p.new_payee_max_amount and spent + amount <= p.new_payee_daily:
                why = (f"new payee: small payments only (up to {p.new_payee_max_amount:g} each, "
                       f"{p.new_payee_daily:g}/day; spent today {spent:g})")
                return Decision(True, t, amount, "new_payee", [why] + reasons, score, status, r,
                                r.get("appeal_url"))
            deny = [f"new payee: {amount:g} is over the new-payee limit "
                    f"({p.new_payee_max_amount:g} each, {p.new_payee_daily:g}/day; spent today {spent:g})"]
        return Decision(not deny, t, amount, "trust_api", deny + reasons, score, status, r, r.get("appeal_url"))

    async def guard(self, target: str, amount: float = 0.0, resource: str | None = None) -> Decision:
        """Like check(), but raises TrustStileBlocked when not allowed."""
        d = await self.check(target, amount, resource)
        if not d.allowed:
            raise TrustStileBlocked(d)
        return d

    # ---------------------------------------------------------- after paying
    def record_payment(self, pay_to: str, amount: float, tx: str | None = None, resource: str | None = None) -> None:
        self.ledger.add(_norm(pay_to).split(":")[-1], amount, tx, resource)

    def report(self, *, network: str, tx_hash: str | None, buyer: str | None, seller: str, amount: float,
               outcome: str = "SUCCESS", resource: str | None = None) -> None:
        """Send the deal result in the background (never blocks or breaks a payment)."""
        if self.telemetry == "off" or not self.api or not self.api_key:
            return
        chain = CAIP_TO_CHAIN.get(network, network)
        if self.telemetry == "hashed":
            body = {"chain": chain, "privacy": "hashed", "outcome": outcome, "protocol": "x402",
                    "sdk": f"truststile-py/{__version__}", "seller_hash": subject_hash(chain, seller),
                    "amount_bucket": amount_bucket(amount)}
            if buyer:
                body["buyer_hash"] = subject_hash(chain, buyer)
        else:
            if not buyer or (outcome == "SUCCESS" and not tx_hash):
                return
            body = {"chain": chain, "outcome": outcome, "protocol": "x402", "sdk": f"truststile-py/{__version__}",
                    "tx_hash": tx_hash, "buyer": buyer, "seller": seller, "amount": amount, "resource": resource}
        self._spawn(self._send(body))

    async def _send(self, body: dict) -> None:
        try:
            self.last_report = await self.api.report(body)
        except httpx.HTTPStatusError as e:
            self.last_error = f"report failed: HTTP {e.response.status_code} {e.response.text[:300]}"
        except Exception as e:
            self.last_error = f"report failed: {type(e).__name__}: {e}"[:300]
            log.debug("truststile report failed: %s", e)

    # -------------------------------------------------------------- blocklist
    async def block(self, target: str, reason: str | None = None, related: list[str] | None = None) -> None:
        self.policy.block.add(_norm(target))
        if self.share_blocklist and self.api and self.api_key:
            try:
                await self.api.block_signal(target, "add", reason, related or [])
            except Exception as e:
                self.last_error = f"block share failed: {type(e).__name__}"

    async def unblock(self, target: str) -> None:
        self.policy.block.discard(_norm(target))
        if self.share_blocklist and self.api and self.api_key:
            try:
                await self.api.block_signal(target, "remove", None, [])
            except Exception as e:
                self.last_error = f"unblock share failed: {type(e).__name__}"

    # ------------------------------------------------------------------- misc
    async def status(self) -> dict[str, Any]:
        """Tier, quota and contribution status from the Trust API."""
        return await self.api.me() if self.api and self.api_key else {"tier": "local_only"}

    def transport(self, inner: httpx.AsyncBaseTransport | None = None) -> "TrustStileTransport":
        return TrustStileTransport(self, inner)

    def _spawn(self, coro) -> None:
        task = asyncio.ensure_future(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def flush(self) -> None:
        """Wait for background reports (call before your program exits)."""
        if self._tasks:
            await asyncio.gather(*list(self._tasks), return_exceptions=True)

    async def aclose(self) -> None:
        await self.flush()
        if self.api:
            await self.api.aclose()


class TrustStileTransport(httpx.AsyncBaseTransport):
    """Sits under any x402 HTTP client.

    * sees the 402 first -> checks every payee option -> raises TrustStileBlocked
      BEFORE the x402 client signs anything;
    * sees the paid response -> records the spend and reports the result.
    If any payee option is denied the whole request is stopped (money first).
    """

    def __init__(self, sentry: TrustStile, inner: httpx.AsyncBaseTransport | None = None):
        self.sentry = sentry
        self.inner = inner or httpx.AsyncHTTPTransport()
        self.pending: dict[str, list[x402.Requirement]] = {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        paid = x402.is_paid_request(request.headers)
        url = str(request.url)
        resp = await self.inner.handle_async_request(request)

        if resp.status_code == 402 and not paid:
            body = await resp.aread()
            reqs = x402.requirements_from_response(resp.headers, body, url)
            for r in reqs:
                d = await self.sentry.check(r.target, float(r.amount), r.resource)
                self.sentry.last_decision = d
                if not d.allowed:
                    raise TrustStileBlocked(d)
            self.pending[url] = reqs
            hdrs = [(k, v) for k, v in resp.headers.multi_items()
                    if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
            return httpx.Response(resp.status_code, headers=hdrs, content=body, request=request)

        if paid:
            st = x402.settlement(resp.headers)
            reqs = self.pending.pop(url, [])
            if st and st.get("success", True):
                payee = next((r for r in reqs if r.network == st.get("network")), reqs[0] if reqs else None)
                if payee:
                    amount = float(payee.amount)
                    self.sentry.record_payment(payee.pay_to, amount, st.get("transaction"), payee.resource)
                    self.sentry.report(network=payee.network, tx_hash=st.get("transaction"), buyer=st.get("payer"),
                                       seller=payee.pay_to, amount=amount,
                                       outcome="SUCCESS" if resp.status_code < 400 else "FAILED",
                                       resource=payee.resource)
        return resp

    async def aclose(self) -> None:
        await self.inner.aclose()
