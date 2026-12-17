import base64
import json

import httpx
import pytest

from truststile import TrustStile, TrustStileBlocked, Policy, subject_hash
from truststile import x402

SELLER = "0x" + "5e" * 20
PAYER = "0x" + "b1" * 20
USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913"
TX = "0x" + "ab" * 32
URL = "https://api.shop-x.com/v1/report"


def b64(d):
    return base64.b64encode(json.dumps(d).encode()).decode()


def required(pay_to=SELLER, atomic="1500000"):
    return b64({"x402Version": 2, "resource": {"url": URL},
                "accepts": [{"scheme": "exact", "network": "eip155:8453", "amount": atomic,
                             "asset": USDC, "payTo": pay_to}]})


class FakeTrustApi:
    """Plays the Trust API server."""
    def __init__(self, score=80, status="TRUSTED", fail=False, signals=None, extra=None):
        self.score, self.status, self.fail, self.signals = score, status, fail, signals or {}
        self.extra = extra or {}
        self.reports, self.blocks, self.score_calls = [], [], []

    def handler(self, req: httpx.Request):
        if self.fail:
            return httpx.Response(503)
        if req.url.path == "/v1/score":
            self.score_calls.append(dict(req.url.params))
            return httpx.Response(200, json={"overall_status": self.status, **self.extra, "trust_score": {
                "score": self.score, "signals": self.signals, "reasons": [{"delta": -20, "reason": "test reason"}]}})
        if req.url.path == "/v1/telemetry/deal-log":
            self.reports.append(json.loads(req.content))
            return httpx.Response(200, json={"accepted": True})
        if req.url.path == "/v1/signals/blocklist":
            self.blocks.append(json.loads(req.content))
            return httpx.Response(200, json={"reporters": 1})
        return httpx.Response(404)


def sentry(api: FakeTrustApi, **kw):
    http = httpx.AsyncClient(transport=httpx.MockTransport(api.handler))
    return TrustStile("dev-key", base_url="http://trust", http=http, **kw)


def seller_server(pay_to=SELLER, settle_ok=True):
    """An x402 resource server: 402 first, then 200 + PAYMENT-RESPONSE when paid."""
    def h(req: httpx.Request):
        if "payment-signature" not in req.headers:
            return httpx.Response(402, headers={"PAYMENT-REQUIRED": required(pay_to)})
        return httpx.Response(200, json={"data": "ok"}, headers={"PAYMENT-RESPONSE": b64(
            {"success": settle_ok, "transaction": TX, "network": "eip155:8453", "payer": PAYER})})
    return httpx.MockTransport(h)


async def fake_x402_flow(client: httpx.AsyncClient):
    """What an x402 client does: request, see 402, sign, retry."""
    r = await client.get(URL)
    assert r.status_code == 402
    return await client.get(URL, headers={"PAYMENT-SIGNATURE": "signed-by-wallet"})


# --- parsing -------------------------------------------------------------------
def test_parse_v2_and_v1():
    reqs = x402.parse_requirements(x402.b64json(required()))
    assert reqs[0].amount == 1.5 and reqs[0].target == f"eip155:8453:{SELLER}" and reqs[0].resource == URL
    v1 = {"accepts": [{"network": "base", "maxAmountRequired": "250000", "asset": USDC, "payTo": SELLER, "resource": URL}]}
    assert x402.parse_requirements(v1)[0].amount == 0.25


# --- local guardrails ------------------------------------------------------------
async def test_limits_and_lists_work_without_server():
    s = TrustStile(base_url=None, policy=Policy(max_per_payment=2, daily_limit=3, block={"evil.com"}))
    assert (await s.check(SELLER, 2.5)).source == "limits"
    assert (await s.check(SELLER, 1, resource="https://pay.evil.com/x")).source == "blocklist"
    assert (await s.check(SELLER, 1.5)).allowed
    s.record_payment(SELLER, 1.5)
    s.record_payment("0x" + "77" * 20, 1.0)
    d = await s.check(SELLER, 1.0)
    assert not d.allowed and "daily_limit" in d.reasons[0]


async def test_allowlist_skips_remote_check():
    api = FakeTrustApi(score=10, status="HIGH_RISK")
    s = sentry(api, policy=Policy(allow={SELLER}))
    assert (await s.check(SELLER, 1)).source == "allowlist" and not api.score_calls


# --- remote risk + failure modes ---------------------------------------------
async def test_risky_counterparty_denied_with_reasons():
    s = sentry(FakeTrustApi(score=20, status="HIGH_RISK"))
    d = await s.check(SELLER, 1)
    assert not d.allowed and any("min_score" in r for r in d.reasons) and "test reason" in d.reasons


async def test_payto_swap_denied():
    s = sentry(FakeTrustApi(score=60, status="CAUTION", signals={"anomaly_payto_changed": True}))
    assert not (await s.check(SELLER, 1)).allowed


async def test_fail_open_small_fail_closed_big():
    s = sentry(FakeTrustApi(fail=True), policy=Policy(fail_open_below=1.0))
    assert (await s.check(SELLER, 0.5)).source == "fail_open"
    d = await s.check(SELLER, 3)
    assert not d.allowed and d.source == "fail_closed"


# --- x402 transport --------------------------------------------------------------
async def test_x402_blocked_before_signing():
    api = FakeTrustApi(score=5, status="BLOCKLISTED")
    s = sentry(api)
    async with httpx.AsyncClient(transport=s.transport(seller_server())) as c:
        with pytest.raises(TrustStileBlocked) as e:
            await c.get(URL)
    assert "BLOCKLISTED" in str(e.value) and api.score_calls[0]["resource"] == URL


async def test_x402_paid_flow_records_and_reports():
    api = FakeTrustApi()
    s = sentry(api, telemetry="full")
    async with httpx.AsyncClient(transport=s.transport(seller_server())) as c:
        r = await fake_x402_flow(c)
    await s.flush()
    assert r.status_code == 200 and s.ledger.spent_today(SELLER) == 1.5
    rep = api.reports[0]
    assert rep["tx_hash"] == TX and rep["buyer"] == PAYER and rep["seller"] == SELLER and rep["resource"] == URL


async def test_hashed_telemetry_hides_addresses():
    api = FakeTrustApi()
    s = sentry(api, telemetry="hashed")
    async with httpx.AsyncClient(transport=s.transport(seller_server())) as c:
        await fake_x402_flow(c)
    await s.flush()
    rep = api.reports[0]
    assert rep["privacy"] == "hashed" and rep["seller_hash"] == subject_hash("base", SELLER)
    assert SELLER not in json.dumps(rep) and "tx_hash" not in rep and rep["amount_bucket"] == "1-10"


async def test_telemetry_off_sends_nothing():
    api = FakeTrustApi()
    s = sentry(api)                    # default: off
    async with httpx.AsyncClient(transport=s.transport(seller_server())) as c:
        await fake_x402_flow(c)
    await s.flush()
    assert api.reports == [] and s.ledger.spent_today() == 1.5


async def test_daily_limit_holds_across_x402_calls():
    s = sentry(FakeTrustApi(), policy=Policy(daily_limit=2.0))
    async with httpx.AsyncClient(transport=s.transport(seller_server())) as c:
        await fake_x402_flow(c)                       # 1.5 spent
        with pytest.raises(TrustStileBlocked):
            await c.get(URL)                          # next 1.5 would exceed 2.0


async def test_block_is_shared_with_related_resource():
    api = FakeTrustApi()
    s = sentry(api)
    await s.block(SELLER, reason="never delivered", related=[URL])
    assert api.blocks[0] == {"target": SELLER, "action": "add", "reason": "never delivered", "related": [URL]}
    assert (await s.check(SELLER, 1)).source == "blocklist"


def test_hash_matches_server_rule():
    import hashlib
    assert subject_hash("base", SELLER.upper().replace("0X", "0x")) == \
        hashlib.sha256(f"trustapi/v1|base|{SELLER}".encode()).hexdigest()


def test_cli_signup_prints_key_once(monkeypatch, capsys):
    from truststile import cli
    from truststile.api import TrustApi

    async def fake_create(self, name=None):
        assert self.base.startswith("https://") and name == "demo"
        return {"api_key": "ps_test123", "tier": "free", "monthly_quota": 1000, "upgrade": "turn on telemetry"}
    monkeypatch.setattr(TrustApi, "create_key", fake_create)
    assert cli.main(["signup", "--name", "demo"]) == 0
    out = capsys.readouterr().out
    assert "ps_test123" in out and "TRUSTSTILE_API_KEY" in out


async def test_api_key_from_environment(monkeypatch):
    monkeypatch.setenv("TRUSTSTILE_API_KEY", "ps_from_env")
    s = TrustStile()
    assert s.api.headers == {"X-API-Key": "ps_from_env"}
    await s.aclose()



# --- new payees: small payments instead of a hard block -----------------------
NEW = {"new_payee": True, "hard_flags": [], "appeal_url": "https://example.com/appeal"}


async def test_new_payee_gets_small_payments_only():
    s = sentry(FakeTrustApi(score=35, status="HIGH_RISK", extra=NEW))
    d = await s.check(SELLER, 1.5)
    assert d.allowed and d.source == "new_payee" and "new payee" in d.reasons[0]
    assert not (await s.check(SELLER, 2.5)).allowed                       # over 2 per payment
    for _ in range(6):                                                    # 6 x 1.5 = 9
        s.record_payment(SELLER, 1.5)
    d = await s.check(SELLER, 1.5)                                        # 9 + 1.5 > 10 per day
    assert not d.allowed and "over the new-payee limit" in d.reasons[0]
    await s.aclose()


async def test_red_flags_never_get_the_new_payee_allowance():
    s = sentry(FakeTrustApi(score=35, status="HIGH_RISK", extra={**NEW, "hard_flags": ["possible payee swap"]}))
    d = await s.check(SELLER, 0.5)
    assert not d.allowed and d.appeal_url == "https://example.com/appeal"
    s2 = sentry(FakeTrustApi(score=3, status="BLOCKLISTED", extra=NEW))
    assert not (await s2.check(SELLER, 0.1)).allowed
    await s.aclose(); await s2.aclose()


async def test_new_payee_limits_are_configurable():
    s = sentry(FakeTrustApi(score=35, status="HIGH_RISK", extra=NEW),
               policy=Policy(new_payee_max_amount=5, new_payee_daily=20))
    assert (await s.check(SELLER, 4.5)).allowed
    await s.aclose()


async def test_blocked_message_carries_appeal_link():
    from truststile.guard import Decision
    e = TrustStileBlocked(Decision(False, "x", 1, "trust_api", ["status HIGH_RISK"], appeal_url="https://a/b"))
    assert "can appeal: https://a/b" in str(e)
