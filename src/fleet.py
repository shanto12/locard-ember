"""fleet — a parallel fleet of Ember investigators under a deterministic
coordinator.

One investigator per alert is the right unit of work, and alerts are
independent — so the queue drains through N investigator workers at once.
The fleet is Ember-only: every worker is the same Muse Ember investigator
(Meta's own cookbook pattern is "Ember subagents run the repeated,
high-volume work in parallel"). The coordinator is plain deterministic
code — no model plans, routes, or judges; it hands out alerts, collects
results, and merges the per-worker cost traces in alert order.

Determinism: each worker investigates with its own transport instance and
its own CostTrace, writing into an indexed slot. The coordinator then
merges traces in alert order (cost_trace.absorb recomputes cumulative
spend), so the merged trace — and every verdict — is identical to a serial
run's. Worker count changes wall-clock time, never outcomes. (In stub
mode this is exact; against the live API the verdicts are the model's,
but the bookkeeping stays in alert order either way.)

Stdlib only (concurrent.futures threads — the workload is I/O-bound API
calls; in stub mode the GIL makes threads no faster, which the timing in
the run summary shows honestly).
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field

from .cost_trace import CostTrace
from .investigator import DEFAULT_EFFORT, InvestigationResult, investigate


@dataclass
class FleetOutcome:
    """Results of a fleet pass, aligned with the input alert order."""
    results: list[InvestigationResult]
    trace: CostTrace                       # merged, in alert order
    workers: int
    seconds: float

    @property
    def alerts_per_minute(self) -> float:
        if self.seconds <= 0:
            return 0.0
        return round(len(self.results) / (self.seconds / 60.0), 2)


@dataclass
class _Slot:
    result: InvestigationResult | None = None
    trace: CostTrace | None = None
    error: str | None = None


def run_fleet(alerts: list[dict], *, workers: int, transport_factory,
              cap_usd: float = 10.00, trace_mode: str = "full",
              effort: str = DEFAULT_EFFORT) -> FleetOutcome:
    """Investigate every alert with `workers` parallel investigators.

    `transport_factory` is a zero-arg callable returning a fresh transport
    per worker (transports are never shared across threads). A worker that
    raises on an alert does not sink the fleet: the alert lands as
    unverifiable with the error recorded, exactly like a verdict that
    failed verification — the pipeline escalates it to a human.
    """
    slots: list[_Slot] = [_Slot() for _ in alerts]
    started = time.perf_counter()

    def work(index: int, alert: dict, transport) -> None:
        slot = slots[index]
        slot.trace = CostTrace(cap_usd=cap_usd, mode=trace_mode)
        try:
            slot.result = investigate(alert, transport=transport,
                                      trace=slot.trace, effort=effort)
        except Exception as exc:  # one bad alert must not sink the fleet
            slot.error = f"{type(exc).__name__}: {exc}"
            slot.result = InvestigationResult(
                alert_id=alert.get("alert_id"), status="unverifiable",
                verdict=None, verification=None, parse_error=slot.error,
            )

    if workers <= 1 or len(alerts) <= 1:
        transport = transport_factory()
        for i, alert in enumerate(alerts):
            work(i, alert, transport)
    else:
        # One transport per worker thread, created lazily by thread id.
        transports: dict[int, object] = {}

        def work_threaded(index: int, alert: dict) -> None:
            import threading
            tid = threading.get_ident()
            if tid not in transports:
                transports[tid] = transport_factory()
            work(index, alert, transports[tid])

        with ThreadPoolExecutor(max_workers=workers) as pool:
            list(pool.map(work_threaded, range(len(alerts)), alerts))

    seconds = time.perf_counter() - started

    merged = CostTrace(cap_usd=cap_usd, mode=trace_mode)
    results: list[InvestigationResult] = []
    for slot in slots:
        results.append(slot.result)
        if slot.trace is not None:
            merged.absorb(slot.trace)
    return FleetOutcome(results=results, trace=merged, workers=workers,
                        seconds=seconds)
