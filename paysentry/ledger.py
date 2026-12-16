"""Remembers what this agent already spent, so daily limits hold across calls.

In memory by default; pass a file path to keep it across restarts.
"""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timezone
from pathlib import Path


def _day(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")


class Ledger:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self.entries: list[dict] = []
        if self.path and self.path.exists():
            try:
                self.entries = json.loads(self.path.read_text("utf-8"))
            except (OSError, ValueError):
                self.entries = []

    def add(self, counterparty: str, amount: float, tx: str | None = None, resource: str | None = None) -> None:
        with self._lock:
            self.entries.append({"ts": time.time(), "to": counterparty.lower(), "amount": float(amount),
                                 "tx": tx, "resource": resource})
            today = _day(time.time())
            self.entries = [e for e in self.entries if _day(e["ts"]) >= _prev_week(today)]
            if self.path:
                self.path.write_text(json.dumps(self.entries), "utf-8")

    def spent_today(self, counterparty: str | None = None) -> float:
        today = _day(time.time())
        return sum(e["amount"] for e in self.entries
                   if _day(e["ts"]) == today and (counterparty is None or e["to"] == counterparty.lower()))

    def history(self) -> list[dict]:
        return list(self.entries)


def _prev_week(day: str) -> str:
    d = datetime.strptime(day, "%Y-%m-%d").replace(tzinfo=timezone.utc).timestamp() - 7 * 86400
    return _day(d)
