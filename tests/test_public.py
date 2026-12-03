"""Public contract tests for agent tool allowlists."""

from __future__ import annotations

import pytest

from toolgate import (
    advance_gate,
    authorize,
    check_call,
    granted,
    open_gate,
    parse_allowlist,
    parse_spec,
    parse_tool,
    run_gate,
)

SPEC_READ = {"tool": "repo.read", "scopes": ["read"], "max_calls": 3, "risk": 1}
SPEC_WRITE = {"tool": "repo.write", "scopes": ["write"], "max_calls": 2, "risk": 3}
ALLOW = {
    "tools": [SPEC_READ, SPEC_WRITE],
    "grants": {"agent-a": ["repo.read"], "agent-b": ["repo.write"]},
}
CALLS = [
    {"agent": "agent-a", "tool": "repo.read", "scope": "read", "count": 1},
    {"agent": "agent-a", "tool": "repo.read", "scope": "read", "count": 2},
    {"agent": "agent-a", "tool": "repo.read", "scope": "read", "count": 1},
]


def test_tool_and_spec_text() -> None:
    assert parse_tool("repo.read") == {"namespace": "repo", "action": "read", "tool": "repo.read"}
    spec = parse_spec(SPEC_READ)
    assert spec == {"tool": "repo.read", "scopes": ["read"], "max_calls": 3, "risk": 1}
    for bad in (
        "repo",
        "repo.read.extra",
        "repo.read-",
        "repo..read",
        "re--ad.read",
        "repo.re--ad",
        "Repo.read",
        "ab.read",
        "repo.re",
        "repo.Read",
    ):
        with pytest.raises(ValueError):
            parse_tool(bad)
    for bad_spec in (
        dict(SPEC_READ, scopes=["read", "write", "admin", "read"]),
        dict(SPEC_READ, scopes=["read", "read"]),
        dict(SPEC_READ, scopes=["delete"]),
        dict(SPEC_READ, max_calls=0),
        dict(SPEC_READ, max_calls=101),
        dict(SPEC_READ, max_calls=True),
        dict(SPEC_READ, risk=0),
        dict(SPEC_READ, risk=6),
        dict(SPEC_READ, risk=True),
        dict(SPEC_READ, extra=1),
    ):
        with pytest.raises(ValueError):
            parse_spec(bad_spec)


def test_allowlist_and_grants() -> None:
    parsed = parse_allowlist(ALLOW)
    assert parsed["names"] == ["repo.read", "repo.write"]
    assert parsed["grants"] == {"agent-a": ["repo.read"], "agent-b": ["repo.write"]}
    seven_tools = [dict(SPEC_READ, tool="repo.tool-%d" % index) for index in range(7)]
    five_agents = {"agent-%d" % index: ["repo.read"] for index in range(1, 6)}
    for bad in (
        {"tools": [SPEC_READ, SPEC_READ], "grants": {}},
        {"tools": [SPEC_READ], "grants": {"agent-a": ["repo.read", "repo.read"]}},
        {"tools": [SPEC_READ], "grants": {"agent-a": ["repo.write"]}},
        {"tools": seven_tools, "grants": {}},
        {"tools": [SPEC_READ], "grants": five_agents},
        {"tools": [SPEC_READ], "grants": {"A": ["repo.read"]}},
        {"tools": [], "grants": {}},
    ):
        with pytest.raises(ValueError):
            parse_allowlist(bad)


def test_grants_stay_inside_one_agent() -> None:
    allowlist = parse_allowlist(ALLOW)
    assert granted(allowlist, "agent-a", "repo.read") is True
    assert granted(allowlist, "agent-a", "repo.write") is False
    assert granted(allowlist, "agent-b", "repo.read") is False
    assert granted(allowlist, "agent-c", "repo.read") is False
    assert granted(allowlist, "agent-a", "repo.delete") is False
    with pytest.raises(ValueError):
        granted(allowlist, "A", "repo.read")


def test_calls_budget_and_reasons() -> None:
    allowlist = parse_allowlist(ALLOW)
    result = authorize(allowlist, CALLS)
    assert result == {
        "allowed": [0, 1],
        "denied": [{"index": 2, "reason": "budget"}],
        "spent": {"agent-a/repo.read": 3},
        "status": "partial",
    }
    assert check_call(allowlist, {"agent": "agent-a", "tool": "repo.read", "scope": "read", "count": 4}) == {
        "allowed": False,
        "reason": "budget",
    }
    assert check_call(allowlist, {"agent": "agent-b", "tool": "repo.read", "scope": "read", "count": 1}) == {
        "allowed": False,
        "reason": "grant",
    }
    assert check_call(allowlist, {"agent": "agent-b", "tool": "repo.write", "scope": "read", "count": 1}) == {
        "allowed": False,
        "reason": "scope",
    }
    assert check_call(allowlist, {"agent": "agent-a", "tool": "repo.delete", "scope": "read", "count": 1}) == {
        "allowed": False,
        "reason": "tool",
    }
    assert check_call(allowlist, {"agent": "agent-a", "tool": "repo.read", "scope": "read", "count": 3}) == {
        "allowed": True,
        "reason": "ok",
    }


def test_gate_stages() -> None:
    allowlist = parse_allowlist(ALLOW)
    report = run_gate(ALLOW, CALLS)
    assert report == {
        "calls": 3,
        "allowed": 2,
        "denied": 1,
        "status": "partial",
        "spent": {"agent-a/repo.read": 3},
    }
    session = open_gate(ALLOW, CALLS)
    with pytest.raises(ValueError):
        advance_gate(session, "checked")
    resolved = advance_gate(session, "resolved")
    with pytest.raises(ValueError):
        advance_gate(resolved, "resolved")
    checked = advance_gate(resolved, "checked")
    assert checked["decisions"][2] == {"index": 2, "allowed": False, "reason": "budget"}
    decided = advance_gate(checked, "decided")
    assert decided["summary"] == authorize(allowlist, CALLS)
    reported = advance_gate(decided, "reported")
    with pytest.raises(ValueError):
        advance_gate(reported, "checked")
    assert session["calls"] is None
    assert reported["report"]["denied"] == 1