"""tools — Locard's local evidence services, callable by the investigator.

The investigator (Muse Ember) does not have to rest its verdict on the
alert payload alone: it can *fetch* evidence by calling these tools, the
way an analyst pivots into the asset inventory, the identity store, and
the threat-intel feed mid-investigation. Tool results feed the verdict,
and claims may cite them (citation source ``tool:<name>``); the evidence
verifier checks those claims against the recorded tool results exactly as
it checks alert-field citations against the raw alert.

Every tool here is a deterministic function of the alert under
investigation — no model, no network. In production Locard these are
backed by the real CMDB / IdP / intel services; for the hackathon they
resolve against the alert's own enrichment blocks, which is exactly the
data those services contributed when the alert was created. Because the
tools are pure, the verifier (or anyone) can re-execute them and get the
same record back — fetched evidence is checkable, not just plausible.

Tool protocol: Chat Completions function-calling shape. The investigator
emits {"name", "arguments"} calls; :func:`execute` runs them and returns
a JSON-able record. Unknown tools and bad arguments raise ValueError —
a failed tool call is surfaced to the model, never silently swallowed.
"""

from __future__ import annotations

# Function schemas handed to the model (Chat Completions `tools` shape).
TOOL_SPECS: list[dict] = [
    {
        "type": "function",
        "function": {
            "name": "lookup_asset",
            "description": (
                "Look up a host or IP in the asset inventory: its role, and "
                "any inventory note (e.g. authorised scanner, backup server)."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "host": {"type": "string", "description": "Host name to look up"},
                    "ip": {"type": "string", "description": "IP address to look up"},
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "lookup_identity",
            "description": (
                "Look up a user in the identity store: HR status, MFA "
                "enrolment, travel record on file, admin status, account dormancy."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "user": {"type": "string", "description": "Username to look up"},
                },
                "required": ["user"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "threat_intel_check",
            "description": (
                "Check an indicator (domain or IP) against the threat-intel "
                "feeds: IOC match, feed name, and the feed's verdict."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "indicator": {"type": "string", "description": "Domain or IP to check"},
                },
                "required": ["indicator"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "recent_auth_events",
            "description": (
                "Summarise recent authentication events for the alert's "
                "subject: failure/success counts, targets, sign-in pattern."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "user": {"type": "string", "description": "Username the events belong to"},
                },
                "required": ["user"],
            },
        },
    },
]

TOOL_NAMES = tuple(spec["function"]["name"] for spec in TOOL_SPECS)

_PARAMETERS = {spec["function"]["name"]: spec["function"]["parameters"]
               for spec in TOOL_SPECS}

_TYPE_CHECKS = {
    "string": lambda v: isinstance(v, str),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
}


def validate_tool_call(name: str, arguments) -> list[str]:
    """Validate one model-emitted tool call against its function schema.

    Returns a list of problems (empty = valid): unknown tool, arguments
    not an object, a required argument missing, an argument the schema
    does not declare, or an argument of the wrong type. The investigator
    runs this BEFORE executing any call (a bad call is surfaced to the
    model as an error, never executed), and the evidence verifier runs it
    over the recorded calls — fetched evidence only counts when the call
    that fetched it was well-formed. Pure and deterministic.
    """
    spec = _PARAMETERS.get(name)
    if spec is None:
        return [f"unknown tool: {name!r} (known: {', '.join(TOOL_NAMES)})"]
    if not isinstance(arguments, dict):
        return [f"tool {name}: arguments must be an object, got {type(arguments).__name__}"]
    problems = []
    properties = spec.get("properties", {})
    for required in spec.get("required", []):
        if arguments.get(required) is None:
            problems.append(f"tool {name}: missing required argument {required!r}")
    for key, value in arguments.items():
        prop = properties.get(key)
        if prop is None:
            problems.append(f"tool {name}: undeclared argument {key!r}")
            continue
        check = _TYPE_CHECKS.get(prop.get("type"))
        if check is not None and value is not None and not check(value):
            problems.append(
                f"tool {name}: argument {key!r} must be {prop.get('type')}, "
                f"got {type(value).__name__}")
    return problems


def _as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def lookup_asset(alert: dict, arguments: dict) -> dict:
    """Asset-inventory record for a host or IP in this alert's world."""
    net = _as_dict(alert.get("network"))
    host = arguments.get("host") or alert.get("host")
    ip = arguments.get("ip") or alert.get("src_ip")
    note = net.get("asset_inventory_note")
    if note:
        role = "authorised vulnerability scanner" if "scanner" in str(note) else "inventoried asset"
    elif str(host or "").startswith("SRV-BACKUP"):
        role = "backup server"
    elif str(host or "").startswith("SRV-"):
        role = "server"
    elif host:
        role = "workstation"
    else:
        role = "external host"
    return {
        "host": host,
        "ip": ip,
        "role": role,
        "inventory_note": note or "no special inventory note",
        "in_asset_inventory": bool(note) or str(host or "").startswith(("WS-", "LT-", "SRV-")),
    }


def lookup_identity(alert: dict, arguments: dict) -> dict:
    """Identity-store record for the alert's user, from its auth block."""
    auth = _as_dict(alert.get("auth"))
    record = {"user": arguments.get("user") or alert.get("user")}
    for key in ("hr_status", "mfa", "travel_record_on_file", "travel_note",
                "days_since_last_logon", "actor_is_admin", "change_ticket",
                "approval_record", "device", "location"):
        if key in auth:
            record[key] = auth[key]
    return record


def threat_intel_check(alert: dict, arguments: dict) -> dict:
    """Threat-intel record for an indicator, from the alert's intel block."""
    intel = _as_dict(alert.get("threat_intel"))
    return {
        "indicator": arguments.get("indicator") or alert.get("domain") or alert.get("src_ip"),
        "ioc_match": intel.get("ioc_match", False),
        "feed": intel.get("feed"),
        "verdict": intel.get("verdict", "no_match"),
    }


def recent_auth_events(alert: dict, arguments: dict) -> dict:
    """Authentication-event summary for the alert's subject."""
    auth = _as_dict(alert.get("auth"))
    record = {"user": arguments.get("user") or alert.get("user")}
    for key in ("failed_attempts", "successful_signins", "distinct_users_targeted",
                "mfa_challenges_failed", "same_source_ip", "signins", "protocol",
                "service", "cause_note", "context"):
        if key in auth:
            record[key] = auth[key]
    return record


_DISPATCH = {
    "lookup_asset": lookup_asset,
    "lookup_identity": lookup_identity,
    "threat_intel_check": threat_intel_check,
    "recent_auth_events": recent_auth_events,
}


def execute(alert: dict, name: str, arguments: dict | None) -> dict:
    """Run one tool call against the alert and return its record.

    Deterministic: the same (alert, name, arguments) always returns the
    same record, so fetched evidence can be re-checked after the fact.
    """
    fn = _DISPATCH.get(name)
    if fn is None:
        raise ValueError(f"unknown tool: {name!r} (known: {', '.join(TOOL_NAMES)})")
    return fn(alert, arguments or {})
