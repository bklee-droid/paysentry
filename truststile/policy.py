"""Local guardrails: they work with no server at all.

All amounts are in USD-stablecoin units (1.0 = 1 USDC).
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Policy:
    # --- spending limits (checked locally, before anything else) ----------
    max_per_payment: float | None = 5.0          # one payment may not exceed this
    daily_limit: float | None = 50.0             # all payments per UTC day
    per_counterparty_daily: float | None = 20.0  # to one wallet per UTC day

    # --- your own lists ---------------------------------------------------------
    allow: set[str] = field(default_factory=set)  # wallets/domains always trusted (limits still apply)
    block: set[str] = field(default_factory=set)  # never pay these

    # --- remote risk check (Trust API) -------------------------------------------
    min_score: int = 40                           # below this -> deny
    deny_statuses: set[str] = field(default_factory=lambda: {"BLOCKLISTED", "HIGH_RISK"})
    # New payees (brand-new wallet/domain, nothing known yet, NO red flags) are not blocked:
    # they get small payments only, until they build a history.
    new_payee_max_amount: float = 2.0             # per payment
    new_payee_daily: float = 10.0                 # per new payee per UTC day
    send_resource: bool = True                    # False: never send the API URL with risk checks
                                                  #   (no domain/graph signals, payee-swap check off)

    # --- when the Trust API can't be reached ----------------------------------
    fail_open_below: float = 1.0                  # allow payments below this; deny larger ones

    def normalized(self) -> "Policy":
        self.allow = {_norm(x) for x in self.allow}
        self.block = {_norm(x) for x in self.block}
        return self


def _norm(x: str) -> str:
    x = x.strip().lower()
    if x.startswith("eip155:") and x.count(":") == 2:   # CAIP-10 -> bare address
        x = x.split(":")[2]
    return x
