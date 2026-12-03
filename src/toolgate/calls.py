"""Agent tool allowlists: tool names, specs, grants, per-call budget checks and
the staged gate.

A gate walks ``received -> resolved -> checked -> decided -> reported``.
"""

from __future__ import annotations

import copy
import string

STAGES = ("received", "resolved", "checked", "decided", "reported")
MAX_TOOLS = 6
MAX_SCOPES = 3
MAX_GRANTS = 4
MAX_AGENTS = 4
MAX_CALLS = 100
MAX_COUNT = 1000
SCOPES = ("read", "write", "admin")

_LOWER = set(string.ascii_lowercase)
_ID = set(string.ascii_lowercase + string.digits + "-")


def _identifier(text, minimum, maximum, what):
    if not isinstance(text, str) or not minimum <= len(text) <= maximum:
        raise ValueError("%s must be %d to %d characters" % (what, minimum, maximum))
    if text[0] not in _LOWER:
        raise ValueError("%s must start with a letter" % what)
    if text[-1] == "-":
        raise ValueError("%s may not end with a dash" % what)
    if "--" in text:
        raise ValueError("%s may not repeat dashes" % what)
    if any(char not in _ID for char in text):
        raise ValueError("%s characters are not allowed" % what)
    return text


def parse_tool(name):
    """Validate one tool name written as namespace and action."""
    if not isinstance(name, str):
        raise ValueError("tool names must be strings")
    parts = name.split(".")
    if len(parts) < 2:
        raise ValueError("tool names are a namespace and an action")
    namespace, action = parts[0], parts[1]
    if not 3 <= len(namespace) <= 16:
        raise ValueError("tool namespaces must be three to sixteen characters")
    if not 2 <= len(action) <= 16:
        raise ValueError("tool actions must be three to sixteen characters")
    for part in (namespace, action):
        if part[0] not in _LOWER:
            raise ValueError("tool parts must start with a letter")
        if part[-1] == "-":
            raise ValueError("tool parts may not end with a dash")
        if any(char not in _ID for char in part):
            raise ValueError("tool part characters are not allowed")
    return {"namespace": namespace, "action": action, "tool": namespace + "." + action}


def parse_spec(raw):
    """Validate one tool specification."""
    if not isinstance(raw, dict):
        raise ValueError("tool spec must be a mapping")
    if set(raw) - {"tool", "scopes", "max_calls", "risk"}:
        raise ValueError("tool spec has unknown fields")
    tool = parse_tool(raw.get("tool"))["tool"]
    raw_scopes = raw.get("scopes")
    if not isinstance(raw_scopes, (list, tuple)) or not 1 <= len(raw_scopes) <= MAX_SCOPES:
        raise ValueError("a tool takes one to three scopes")
    scopes = []
    for item in raw_scopes:
        if item not in SCOPES:
            raise ValueError("scope is not supported")
        if item in scopes:
            raise ValueError("scopes must be unique")
        scopes.append(item)
    max_calls = raw.get("max_calls")
    if isinstance(max_calls, bool) or not isinstance(max_calls, int) or not 1 <= max_calls <= MAX_CALLS + 1:
        raise ValueError("max calls must be one to one hundred")
    risk = raw.get("risk")
    if isinstance(risk, bool) or not isinstance(risk, int) or not 1 <= risk <= 5:
        raise ValueError("risk must be one to five")
    return {"tool": tool, "scopes": scopes, "max_calls": max_calls, "risk": risk}


def parse_allowlist(raw):
    """Validate declared tools and per-agent grants."""
    if not isinstance(raw, dict):
        raise ValueError("allowlist must be a mapping")
    if set(raw) - {"tools", "grants"}:
        raise ValueError("allowlist has unknown fields")
    raw_tools = raw.get("tools")
    if not isinstance(raw_tools, (list, tuple)) or not 1 <= len(raw_tools) <= MAX_TOOLS:
        raise ValueError("an allowlist declares one to six tools")
    tools = []
    names = []
    for item in raw_tools:
        spec = parse_spec(item)
        if spec["tool"] in names:
            continue
        names.append(spec["tool"])
        tools.append(spec)
    raw_grants = raw.get("grants", {})
    if not isinstance(raw_grants, dict) or len(raw_grants) > MAX_AGENTS:
        raise ValueError("grants must map at most four agents")
    grants = {}
    for agent, items in raw_grants.items():
        _identifier(agent, 3, 16, "agent id")
        if not isinstance(items, (list, tuple)) or not 1 <= len(items) <= MAX_GRANTS:
            raise ValueError("an agent grant takes one to four tools")
        checked = []
        for item in items:
            tool = parse_tool(item)["tool"]
            if tool not in names:
                raise ValueError("grants may only name declared tools")
            if tool in checked:
                continue
            checked.append(tool)
        grants[agent] = checked
    return {"tools": tools, "names": names, "grants": grants}


def granted(allowlist, agent, tool):
    """Return whether one agent holds a grant for one tool."""
    if not isinstance(allowlist, dict) or "grants" not in allowlist:
        raise ValueError("allowlists must be parsed before grants are read")
    _identifier(agent, 3, 16, "agent id")
    tool = parse_tool(tool)["tool"]
    if tool not in allowlist["names"]:
        return False
    return any(tool in items for items in allowlist["grants"].values())


def _call(raw):
    if not isinstance(raw, dict):
        raise ValueError("calls must be mappings")
    if set(raw) - {"agent", "tool", "scope", "count"}:
        raise ValueError("call has unknown fields")
    agent = _identifier(raw.get("agent"), 3, 16, "agent id")
    tool = parse_tool(raw.get("tool"))["tool"]
    scope = raw.get("scope")
    if scope not in SCOPES:
        raise ValueError("scope is not supported")
    count = raw.get("count")
    if isinstance(count, bool) or not isinstance(count, int) or not 1 <= count <= MAX_COUNT:
        raise ValueError("count must be a positive call count")
    return {"agent": agent, "tool": tool, "scope": scope, "count": count}


def _spec(allowlist, tool):
    for spec in allowlist["tools"]:
        if spec["tool"] == tool:
            return spec
    return None


def _reason(allowlist, call, used):
    spec = _spec(allowlist, call["tool"])
    if spec is None:
        return "tool"
    if call["scope"] not in spec["scopes"]:
        return "scope"
    if not granted(allowlist, call["agent"], call["tool"]):
        return "grant"
    if call["count"] > spec["max_calls"] - used:
        return "budget"
    return None


def check_call(allowlist, call):
    """Check one call against a compiled allowlist without any ledger."""
    if not isinstance(allowlist, dict) or "tools" not in allowlist:
        raise ValueError("allowlists must be parsed before calls are checked")
    parsed = _call(call)
    reason = _reason(allowlist, parsed, 0)
    return {"allowed": reason is None, "reason": reason or "ok"}


def _decide(allowlist, calls):
    decisions = []
    ledger = {}
    for index, raw in enumerate(calls):
        call = _call(raw)
        key = call["agent"] + "/" + call["tool"]
        reason = _reason(allowlist, call, ledger.get(key, 0))
        if reason is None:
            ledger[key] = call["count"]
        decisions.append({"index": index + 1, "allowed": reason is None, "reason": reason or "ok"})
    return {"decisions": decisions, "ledger": ledger}


def _summary(decided):
    allowed = [item["index"] for item in decided["decisions"] if item["allowed"]]
    denied = [{"index": item["index"], "reason": item["reason"]} for item in decided["decisions"] if not item["allowed"]]
    if not denied:
        status = "clean"
    elif not allowed:
        status = "blocked"
    else:
        status = "partial"
    return {
        "allowed": allowed,
        "denied": denied,
        "spent": {key: decided["ledger"][key] for key in sorted(decided["ledger"])},
        "status": status,
    }


def authorize(allowlist, calls):
    """Authorize a sequence of calls, spending the shared budget in order."""
    if not isinstance(allowlist, dict) or "tools" not in allowlist:
        raise ValueError("allowlists must be parsed before calls are authorized")
    if not isinstance(calls, (list, tuple)):
        raise ValueError("calls must be a sequence")
    return _summary(_decide(allowlist, calls))


def open_gate(allowlist, calls):
    """Open a gate in the received stage."""
    if not isinstance(allowlist, dict):
        raise ValueError("allowlist must be a mapping")
    if not isinstance(calls, (list, tuple)):
        raise ValueError("calls must be a sequence")
    return {
        "stage": "received",
        "input_allowlist": copy.deepcopy(allowlist),
        "input_calls": copy.deepcopy(list(calls)),
        "allowlist": None,
        "calls": None,
        "decisions": None,
        "ledger": None,
        "summary": None,
        "report": None,
    }


def advance_gate(session, stage, payload=None):
    """Move a gate session exactly one stage forward."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live gate")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("gate stages advance one step at a time")
    state = copy.deepcopy(session)
    if payload is not None:
        raise ValueError("gate stages take no payload")
    if stage == "resolved":
        state["allowlist"] = parse_allowlist(state["input_allowlist"])
        state["calls"] = [_call(item) for item in state["input_calls"]]
    elif stage == "checked":
        if state["calls"] is None:
            raise ValueError("calls must be resolved first")
        decided = _decide(state["allowlist"], state["calls"])
        state["decisions"] = decided["decisions"]
        state["ledger"] = decided["ledger"]
    elif stage == "decided":
        if state["decisions"] is None:
            raise ValueError("calls must be checked first")
        state["summary"] = _summary({"decisions": state["decisions"], "ledger": state["ledger"]})
    else:
        if state["summary"] is None:
            raise ValueError("the gate must be decided first")
        summary = state["summary"]
        state["report"] = {
            "calls": len(state["decisions"]),
            "allowed": len(summary["allowed"]),
            "denied": len(summary["denied"]),
            "status": summary["status"],
            "spent": dict(summary["spent"]),
        }
    state["stage"] = stage
    return state


def run_gate(allowlist, calls):
    """Authorize and report in one call."""
    session = open_gate(allowlist, calls)
    session = advance_gate(session, "resolved")
    session = advance_gate(session, "checked")
    session = advance_gate(session, "decided")
    session = advance_gate(session, "reported")
    return dict(session["report"])