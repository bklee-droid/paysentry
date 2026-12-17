# Changelog

## 0.2.0
- **Renamed from `paysentry` to `truststile`** (package, import, CLI, env vars `TRUSTSTILE_API_KEY` / `TRUSTSTILE_API_URL`; the old `PAYSENTRY_*` env vars still work).
- New payees are no longer hard-blocked: with no red flags they get small payments only
  (`Policy.new_payee_max_amount=2`, `new_payee_daily=10`). Replaces `unknown_max_amount`.
- Decisions and `TrustStileBlocked` carry an `appeal_url`. Appeals process: APPEALS.md.

## 0.1.1
- Project links (source, issues, demo) on PyPI. No code changes.

## 0.1.0
- First release: local limits and lists, Trust API risk check, x402 transport, opt-in telemetry,
  shared blocklist with vote protection, `truststile signup` / `truststile status`, demo agent.
