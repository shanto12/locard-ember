"""cost_trace — per-call token/cost logger for Muse Ember, with the $10 cap built in.

Every Meta Model API call the investigator makes passes through :class:`CostTrace`.
For each call it records the timestamp, model, a SHA-256 hash of the prompt, the
token counts (input / cached input / output), the computed cost at the published
Ember rates, and the cumulative spend against the project cap.

Published Muse Ember rates (per 1M tokens, standard tier):
    input          $0.10
    cached input   $0.004
    output         $0.50
If a single request's input exceeds 200,000 tokens, ALL rates triple
($0.30 / $0.012 / $1.50). This logger flags any such request loudly — the
pipeline is designed to batch under that tier, so a flag means a bug.

The export produced by :meth:`CostTrace.export` is the prompt/token trace the
hackathon submission requires: it is written from the live log, never
reconstructed after the fact.

Trace modes: the rules demand a "prompt/token trace" but publish no format,
so the trace runs in one of two modes (``CostTrace(mode=...)``):

  * ``"full"`` (default) — every call records its full prompt AND full
    response locally, alongside hashes and token counts. The final export
    can then be produced in whatever shape the submission form turns out
    to want. :meth:`CostTrace.export` strips the content by default (the
    public artefact carries hashes + counts + costs); pass
    ``include_content=True`` for the local full log.
  * ``"hash"`` — only hashes, token counts and costs are kept; prompt and
    response text are never stored.

Reasoning effort: Muse Ember's reasoning is mandatory and defaults to max
effort, which burns budget silently. Every call therefore records the
reasoning ``effort`` it ran at and its reasoning-token count, and
:meth:`CostTrace.summary` breaks spend down per effort level — the
cost-engineering evidence for the build's unit economics.

Stdlib only. No network calls.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

MODEL_ID = "muse-ember-1.0"
DEFAULT_CAP_USD = 10.00

# Published rates, USD per 1M tokens.
RATE_INPUT = 0.10
RATE_CACHED_INPUT = 0.004
RATE_OUTPUT = 0.50

# Requests with more input tokens than this are billed at 3x on every rate.
LONG_CONTEXT_INPUT_THRESHOLD = 200_000
LONG_CONTEXT_MULTIPLIER = 3


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def prompt_hash(prompt: str) -> str:
    """SHA-256 hex digest of a prompt string (the trace stores hashes, and the
    full prompt too when the caller passes it — see log_call)."""
    return hashlib.sha256(prompt.encode("utf-8")).hexdigest()


def compute_cost_usd(input_tokens: int, cached_input_tokens: int, output_tokens: int) -> tuple[float, bool]:
    """Cost of one call at published rates. Returns (cost_usd, over_tier).

    cached_input_tokens are billed at the cached rate and must not exceed
    input_tokens. over_tier is True when input_tokens crosses the 200K
    long-context threshold and the 3x multiplier applies to the whole call.
    """
    if cached_input_tokens > input_tokens:
        raise ValueError("cached_input_tokens cannot exceed input_tokens")
    over_tier = input_tokens > LONG_CONTEXT_INPUT_THRESHOLD
    multiplier = LONG_CONTEXT_MULTIPLIER if over_tier else 1
    uncached = input_tokens - cached_input_tokens
    cost = (
        uncached * RATE_INPUT
        + cached_input_tokens * RATE_CACHED_INPUT
        + output_tokens * RATE_OUTPUT
    ) * multiplier / 1_000_000
    return cost, over_tier


# Reasoning-effort values Muse Ember accepts. "none" is NOT one of them
# (the API returns HTTP 400), and an unset effort defaults to "max" on the
# API side — so the trace refuses to record a call at an unlisted effort:
# an unaccounted effort is an accounting bug, not a style issue.
EFFORT_LEVELS = ("minimal", "low", "medium", "high", "xhigh", "max")


@dataclass
class CallRecord:
    seq: int
    ts: str
    model: str
    purpose: str                 # e.g. "investigate", "retry_after_bounce"
    prompt_hash: str
    prompt_chars: int
    input_tokens: int
    cached_input_tokens: int
    output_tokens: int
    cost_usd: float
    cumulative_usd: float
    over_tier: bool              # True if this call crossed the 200K-input tier
    over_cap: bool               # True if cumulative spend passed the cap after this call
    prompt: str | None = None    # full prompt text (full trace mode only)
    effort: str = "minimal"      # reasoning effort the call ran at
    reasoning_tokens: int = 0    # reasoning tokens billed inside output_tokens
    response: str | None = None  # full response text (full trace mode only)
    response_hash: str | None = None
    turn: int = 0                # tool-loop turn within its investigation (0 = first call)
    preflight_tokens: int | None = None  # token-count preflight for this call, when taken


@dataclass
class CostTrace:
    """Append-only log of every model call, with running spend vs the cap."""

    cap_usd: float = DEFAULT_CAP_USD
    model: str = MODEL_ID
    mode: str = "full"           # "full" (prompts+responses kept) | "hash"
    calls: list[CallRecord] = field(default_factory=list)
    total_usd: float = 0.0

    def log_call(
        self,
        *,
        purpose: str,
        prompt: str,
        input_tokens: int,
        output_tokens: int,
        cached_input_tokens: int = 0,
        effort: str = "minimal",
        reasoning_tokens: int = 0,
        response: str | None = None,
        turn: int = 0,
        preflight_tokens: int | None = None,
    ) -> CallRecord:
        """Record one completed API call and return its record.

        Raises ValueError on inconsistent token counts or an unlisted
        reasoning effort. Warns via the record's flags (over_tier /
        over_cap) rather than raising on budget issues — the caller decides
        whether to halt; the flags make sure the trace itself shows exactly
        when a line was crossed.

        Tier accounting is PER TURN: ``input_tokens`` is the whole request
        as billed — cached tokens included, and, inside a tool loop, the
        accumulated conversation history included — because that is what
        the 200K tier counts. A multi-round investigation can therefore
        cross the tier on a later turn even when its first turn was small;
        ``turn`` records which turn of the investigation each call was,
        and summary() lists every crossing by turn.

        In "full" mode the prompt and response text are stored on the
        record; in "hash" mode only their hashes are. ``reasoning_tokens``
        is informational (it is a subset of ``output_tokens``, billed at the
        output rate) and powers the per-effort accounting in summary().
        ``preflight_tokens`` is the token-count preflight taken before the
        call was sent (Meta's input_tokens endpoint shape; see the
        transports) — the priced-before-sending evidence.
        """
        if effort not in EFFORT_LEVELS:
            raise ValueError(
                f"unaccounted reasoning effort {effort!r}: must be one of "
                f"{EFFORT_LEVELS} ('none' is invalid on the API and an unset "
                "effort defaults to 'max')")
        if reasoning_tokens > output_tokens:
            raise ValueError("reasoning_tokens cannot exceed output_tokens")
        cost, over_tier = compute_cost_usd(input_tokens, cached_input_tokens, output_tokens)
        self.total_usd = round(self.total_usd + cost, 8)
        keep = self.mode == "full"
        record = CallRecord(
            seq=len(self.calls) + 1,
            ts=_utcnow(),
            model=self.model,
            purpose=purpose,
            prompt_hash=prompt_hash(prompt),
            prompt_chars=len(prompt),
            input_tokens=input_tokens,
            cached_input_tokens=cached_input_tokens,
            output_tokens=output_tokens,
            cost_usd=round(cost, 8),
            cumulative_usd=self.total_usd,
            over_tier=over_tier,
            over_cap=self.total_usd > self.cap_usd,
            prompt=prompt if keep else None,
            effort=effort,
            reasoning_tokens=reasoning_tokens,
            response=response if keep else None,
            response_hash=prompt_hash(response) if response is not None else None,
            turn=turn,
            preflight_tokens=preflight_tokens,
        )
        self.calls.append(record)
        return record

    def absorb(self, other: "CostTrace") -> None:
        """Merge another trace's calls into this one, in order.

        Used by the parallel fleet: each worker traces into its own
        CostTrace, and the coordinator absorbs them in alert order. Costs
        and cumulative totals are recomputed from the token counts, so the
        merged trace is identical to one a serial run would have produced.
        Sequence numbers are reassigned; per-call content (prompt/response,
        when the mode keeps them) is carried over.
        """
        for call in other.calls:
            cost, over_tier = compute_cost_usd(
                call.input_tokens, call.cached_input_tokens, call.output_tokens)
            self.total_usd = round(self.total_usd + cost, 8)
            self.calls.append(CallRecord(
                seq=len(self.calls) + 1,
                ts=call.ts,
                model=call.model,
                purpose=call.purpose,
                prompt_hash=call.prompt_hash,
                prompt_chars=call.prompt_chars,
                input_tokens=call.input_tokens,
                cached_input_tokens=call.cached_input_tokens,
                output_tokens=call.output_tokens,
                cost_usd=round(cost, 8),
                cumulative_usd=self.total_usd,
                over_tier=over_tier,
                over_cap=self.total_usd > self.cap_usd,
                prompt=call.prompt if self.mode == "full" else None,
                effort=call.effort,
                reasoning_tokens=call.reasoning_tokens,
                response=call.response if self.mode == "full" else None,
                response_hash=call.response_hash,
                turn=call.turn,
                preflight_tokens=call.preflight_tokens,
            ))

    # -- reporting ---------------------------------------------------------

    def summary(self) -> dict:
        total_in = sum(c.input_tokens for c in self.calls)
        total_cached = sum(c.cached_input_tokens for c in self.calls)
        total_out = sum(c.output_tokens for c in self.calls)
        by_effort: dict[str, dict] = {}
        for c in self.calls:
            bucket = by_effort.setdefault(c.effort, {
                "calls": 0, "input_tokens": 0, "output_tokens": 0,
                "reasoning_tokens": 0, "usd": 0.0,
            })
            bucket["calls"] += 1
            bucket["input_tokens"] += c.input_tokens
            bucket["output_tokens"] += c.output_tokens
            bucket["reasoning_tokens"] += c.reasoning_tokens
            bucket["usd"] = round(bucket["usd"] + c.cost_usd, 8)
        return {
            "model": self.model,
            "trace_mode": self.mode,
            "calls": len(self.calls),
            "input_tokens": total_in,
            "cached_input_tokens": total_cached,
            "output_tokens": total_out,
            "reasoning_tokens": sum(c.reasoning_tokens for c in self.calls),
            "spend_by_effort": by_effort,
            "total_usd": round(self.total_usd, 6),
            "cap_usd": self.cap_usd,
            "remaining_usd": round(self.cap_usd - self.total_usd, 6),
            "over_tier_calls": sum(1 for c in self.calls if c.over_tier),
            "over_tier_turns": [
                {"seq": c.seq, "purpose": c.purpose, "turn": c.turn,
                 "input_tokens": c.input_tokens}
                for c in self.calls if c.over_tier
            ],
            "preflight_over_tier_calls": sum(
                1 for c in self.calls
                if c.preflight_tokens is not None
                and c.preflight_tokens > LONG_CONTEXT_INPUT_THRESHOLD),
            "max_preflight_tokens": max(
                (c.preflight_tokens for c in self.calls
                 if c.preflight_tokens is not None), default=None),
            "cost_per_call_usd": round(self.total_usd / len(self.calls), 8) if self.calls else 0.0,
        }

    def export(self, path: str | Path, *, include_content: bool = False) -> Path:
        """Write the prompt/token trace as JSON.

        Shape: run metadata (model, cap, totals, per-effort spend), one
        entry per call with the prompt/response hashes, token counts,
        per-call and cumulative cost, effort, and tier/cap flags.

        By default the exported artefact carries hashes and counts only —
        full prompt/response text stays out of any public artefact.
        ``include_content=True`` writes the local full log (prompts and
        responses verbatim), from which an export in any other shape the
        submission form might want can be regenerated.
        """
        path = Path(path)
        calls = []
        for c in self.calls:
            raw = asdict(c)
            if not include_content:
                raw["prompt"] = None
                raw["response"] = None
            calls.append(raw)
        payload = {
            "kind": "locard-ember-prompt-token-trace",
            "generated_at": _utcnow(),
            "content_included": include_content,
            "summary": self.summary(),
            "calls": calls,
        }
        path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        return path

    def export_csv(self, path: str | Path) -> Path:
        """Write the trace as CSV (one row per call) — a second ready-made
        shape in case the submission form wants a spreadsheet-style trace."""
        import csv

        path = Path(path)
        with path.open("w", encoding="utf-8", newline="") as fh:
            writer = csv.writer(fh)
            writer.writerow([
                "seq", "ts", "model", "purpose", "effort", "turn",
                "prompt_hash", "response_hash", "input_tokens",
                "cached_input_tokens", "output_tokens", "reasoning_tokens",
                "preflight_tokens", "cost_usd", "cumulative_usd",
                "over_tier", "over_cap",
            ])
            for c in self.calls:
                writer.writerow([
                    c.seq, c.ts, c.model, c.purpose, c.effort, c.turn,
                    c.prompt_hash, c.response_hash, c.input_tokens,
                    c.cached_input_tokens, c.output_tokens, c.reasoning_tokens,
                    c.preflight_tokens, c.cost_usd, c.cumulative_usd,
                    c.over_tier, c.over_cap,
                ])
        return path

    @classmethod
    def load(cls, path: str | Path) -> "CostTrace":
        """Reload a previously exported trace (for evals and the demo)."""
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        trace = cls(cap_usd=payload["summary"]["cap_usd"],
                    model=payload["summary"]["model"],
                    mode=payload["summary"].get("trace_mode", "full"))
        for raw in payload["calls"]:
            trace.calls.append(CallRecord(**raw))
        trace.total_usd = payload["summary"]["total_usd"]
        return trace
