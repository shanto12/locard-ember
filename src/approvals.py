"""approvals — Locard's human-in-the-loop TIERED approval queue.

Locard never lets a model pull a destructive lever alone. Every action the
investigator recommends is tiered by blast radius, and the tier decides who
— if anyone — must approve before it executes:

  Tier 0 — AUTO:        reversible bookkeeping (close a false positive,
                        tag an asset). Executes immediately, still audited.
  Tier 1 — ANALYST:     reversible containment (isolate a host, disable a
                        user, force a password reset). One analyst approves.
  Tier 2 — IR LEAD:     destructive or wide-blast actions (wipe a host,
                        block a domain at egress, delete an account).
                        An incident-response lead approves. No exceptions.

Decisions (request, grant, denial, execution) are written to the hash-chained
audit log by the caller. The queue itself is deliberately simple — in-memory
with a JSON snapshot — because the demo surface is a thin page/CLI over it;
the tiering policy is the product, not the storage.
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from enum import IntEnum
from pathlib import Path


class ApprovalTier(IntEnum):
    AUTO = 0
    ANALYST = 1
    IR_LEAD = 2


# The action catalogue and its tiers. Anything not listed defaults to the
# highest tier — unknown actions fail safe, never open.
ACTION_TIERS: dict[str, ApprovalTier] = {
    "close_alert": ApprovalTier.AUTO,
    "tag_asset": ApprovalTier.AUTO,
    "isolate_host": ApprovalTier.ANALYST,
    "disable_user": ApprovalTier.ANALYST,
    "reset_password": ApprovalTier.ANALYST,
    "block_domain_egress": ApprovalTier.IR_LEAD,
    "wipe_host": ApprovalTier.IR_LEAD,
    "delete_account": ApprovalTier.IR_LEAD,
}


def required_tier(action: str) -> ApprovalTier:
    """Tier required for an action; unknown actions default to IR_LEAD."""
    return ACTION_TIERS.get(action, ApprovalTier.IR_LEAD)


@dataclass
class ApprovalRequest:
    request_id: int
    alert_id: str
    action: str
    tier: ApprovalTier
    reason: str
    status: str = "pending"        # pending | approved | denied | executed
    decided_by: str | None = None

    @property
    def needs_human(self) -> bool:
        return self.tier > ApprovalTier.AUTO


@dataclass
class ApprovalQueue:
    requests: list[ApprovalRequest] = field(default_factory=list)

    def enqueue(self, *, alert_id: str, action: str, reason: str) -> ApprovalRequest:
        """Queue a recommended action. Tier 0 requests are born approved."""
        tier = required_tier(action)
        req = ApprovalRequest(
            request_id=len(self.requests) + 1,
            alert_id=alert_id,
            action=action,
            tier=tier,
            reason=reason,
            status="approved" if tier == ApprovalTier.AUTO else "pending",
            decided_by="auto (tier 0)" if tier == ApprovalTier.AUTO else None,
        )
        self.requests.append(req)
        return req

    def pending(self, min_tier: ApprovalTier = ApprovalTier.ANALYST) -> list[ApprovalRequest]:
        return [r for r in self.requests if r.status == "pending" and r.tier >= min_tier]

    def decide(self, request_id: int, *, approve: bool, decided_by: str) -> ApprovalRequest:
        """Record a human decision. Caller is responsible for checking the
        decider's authority matches the tier (analyst vs IR lead) — the demo
        UI enforces it; this layer records it."""
        for req in self.requests:
            if req.request_id == request_id:
                if req.status != "pending":
                    raise ValueError(f"Request {request_id} already {req.status}")
                req.status = "approved" if approve else "denied"
                req.decided_by = decided_by
                return req
        raise KeyError(f"No such approval request: {request_id}")

    def mark_executed(self, request_id: int) -> ApprovalRequest:
        for req in self.requests:
            if req.request_id == request_id:
                if req.status != "approved":
                    raise ValueError(f"Request {request_id} is {req.status}, not approved")
                req.status = "executed"
                return req
        raise KeyError(f"No such approval request: {request_id}")

    # -- demo persistence ---------------------------------------------------

    def snapshot(self, path: str | Path) -> Path:
        path = Path(path)
        path.write_text(json.dumps([asdict(r) for r in self.requests], indent=2), encoding="utf-8")
        return path
