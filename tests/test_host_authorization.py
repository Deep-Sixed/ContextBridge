"""Milestone 1.1b: each device enforces every call's scopes itself, independently of the gateway."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import pytest
from fastmcp.exceptions import ToolError
from test_federation import FAKE_TOOLS, fake_section
from test_remote import DEVICE, HI, authorized, connected_agent, gateway, mcp, write_agent_config

from contextbridge.computer import authz
from contextbridge.computer import server as server_mod
from contextbridge.computer.authz import (
    ARGUMENT_SCOPES,
    HOST_SCOPE_ENFORCEMENT,
    TOOL_SCOPES,
    ArgumentRule,
    HostScopeDenied,
    host_authorize,
    load_host_scopes,
    wire_scopes,
)
from contextbridge.computer.policy import PolicyError
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_EXECUTE,
    SCOPE_PROCESS,
    SCOPE_READ,
    SCOPE_WRITE,
)
from contextbridge.remote import hub as hub_mod
from contextbridge.remote.agent import load_agent_config
from contextbridge.remote.hub import RemoteDenied
from contextbridge.remote.protocol import FEATURE_CALL_SCOPES, FEATURE_TOOL_UPDATES, GATEWAY_FEATURES

EVERY = frozenset(ALL_SCOPES)


def events(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def agent_events(tmp_path: Path, event: str) -> list[dict]:
    return [e for e in events(tmp_path / "agent-audit.jsonl") if e["event"] == event]


ALIASES = {"@secret": "docs/secret.txt", "@notes": "docs/notes.md"}


def _strip(value):
    """Strip and expand an alias; a raw alias names no file, so running with it would fail."""
    if not isinstance(value, str):
        raise TypeError("path must be a string")
    value = value.strip()
    return ALIASES.get(value, value)


def _secret_rule(monkeypatch):
    """read_file of docs/secret.txt needs computer:execute as well; aliases are expanded."""
    monkeypatch.setitem(
        ARGUMENT_SCOPES,
        "read_file",
        ArgumentRule(field="path", normalize=_strip, scopes=lambda v: (SCOPE_EXECUTE,) if v.endswith("secret.txt") else ()),
    )


# ------------------------------------------------------------------ host ceiling config


def test_host_ceiling_defaults_to_the_legacy_scopes_and_rejects_unknown_names():
    assert load_host_scopes(None) == frozenset(LEGACY_SCOPES)
    assert load_host_scopes([SCOPE_READ]) == {SCOPE_READ}
    assert load_host_scopes([]) == frozenset()  # an owner may allow nothing
    with pytest.raises(PolicyError, match="unknown scope"):
        load_host_scopes([SCOPE_READ, "computer:reed"])
    with pytest.raises(PolicyError, match="list"):
        load_host_scopes("computer:read")


def test_host_ceiling_does_not_grow_when_a_scope_is_added(monkeypatch):
    monkeypatch.setattr(authz, "ALL_SCOPES", (*ALL_SCOPES, "logs:read"))
    assert "logs:read" not in load_host_scopes(None)  # an upgraded agent gains nothing
    assert load_host_scopes([SCOPE_READ, "logs:read"]) == {SCOPE_READ, "logs:read"}  # unless its owner lists it


def test_agent_config_reads_the_host_ceiling(tmp_path, workspace):
    default = load_agent_config(write_agent_config(tmp_path, workspace, "ws://127.0.0.1:8792"))
    assert default.scopes == frozenset(LEGACY_SCOPES)
    narrowed = load_agent_config(write_agent_config(tmp_path, workspace, "ws://127.0.0.1:8792", scopes=[SCOPE_READ]))
    assert narrowed.scopes == {SCOPE_READ}
    with pytest.raises(PolicyError, match="unknown scope"):
        load_agent_config(write_agent_config(tmp_path, workspace, "ws://127.0.0.1:8792", scopes=["root"]))


# ------------------------------------------------------------------ host_authorize


def test_host_requires_every_scope_in_its_ceiling_and_in_the_gateways_authorization():
    assert host_authorize("read_file", {"path": "x"}, ceiling=EVERY, authorized=(SCOPE_READ,)) == {}
    # Outside the device's own ceiling: denied even when the gateway authorized it.
    with pytest.raises(HostScopeDenied, match=r"own scope policy.*needs computer:execute"):
        host_authorize("run_command", {}, ceiling={SCOPE_READ}, authorized=EVERY)
    # Not authorized by the gateway: denied even when the ceiling allows it.
    with pytest.raises(HostScopeDenied, match=r"did not authorize.*missing computer:execute"):
        host_authorize("run_command", {}, ceiling=EVERY, authorized=(SCOPE_READ,))
    with pytest.raises(HostScopeDenied, match="did not authorize"):
        host_authorize("run_command", {}, ceiling=EVERY, authorized=())
    # A gateway that predates sending scopes: the ceiling alone applies.
    assert host_authorize("run_command", {}, ceiling=EVERY, authorized=None) == {}
    with pytest.raises(HostScopeDenied, match="own scope policy"):
        host_authorize("run_command", {}, ceiling={SCOPE_READ}, authorized=None)
    # A tool the device cannot resolve requirements for is never authorized.
    with pytest.raises(HostScopeDenied, match="not available"):
        host_authorize("list_services", {}, ceiling=EVERY, authorized=EVERY)


def test_host_enforces_multi_scope_requirements(monkeypatch):
    assert HOST_SCOPE_ENFORCEMENT
    monkeypatch.setitem(TOOL_SCOPES, "run_command", (SCOPE_EXECUTE, SCOPE_PROCESS))
    with pytest.raises(HostScopeDenied, match="missing computer:process"):
        host_authorize("run_command", {}, ceiling=EVERY, authorized=(SCOPE_EXECUTE,))
    with pytest.raises(HostScopeDenied, match=r"own scope policy.*needs computer:process"):
        host_authorize("run_command", {}, ceiling={SCOPE_EXECUTE}, authorized=EVERY)
    assert host_authorize("run_command", {}, ceiling=EVERY, authorized=(SCOPE_EXECUTE, SCOPE_PROCESS)) == {}


def test_host_resolves_argument_scopes_itself_and_normalizes(monkeypatch):
    _secret_rule(monkeypatch)
    # The gateway said read was enough; the device resolves the argument scope itself.
    with pytest.raises(HostScopeDenied, match="missing computer:execute"):
        host_authorize("read_file", {"path": " @secret "}, ceiling=EVERY, authorized=(SCOPE_READ,))
    with pytest.raises(HostScopeDenied, match="own scope policy"):
        host_authorize("read_file", {"path": "docs/secret.txt"}, ceiling={SCOPE_READ}, authorized=EVERY)
    # Allowed: the normalized value is what the call runs with.
    updates = host_authorize("read_file", {"path": " @secret "}, ceiling=EVERY, authorized=EVERY)
    assert updates == {"path": "docs/secret.txt"}
    # A value the rule rejects is denied.
    with pytest.raises(HostScopeDenied, match="not available"):
        host_authorize("read_file", {"path": 7}, ceiling=EVERY, authorized=EVERY)


def test_host_checks_a_federated_tool_against_its_own_configured_scope():
    assert host_authorize("fake_echo", {}, ceiling=EVERY, authorized=(SCOPE_WRITE,), federated_scope=SCOPE_WRITE) == {}
    with pytest.raises(HostScopeDenied, match="own scope policy"):
        host_authorize("fake_echo", {}, ceiling={SCOPE_READ}, authorized=EVERY, federated_scope=SCOPE_WRITE)
    with pytest.raises(HostScopeDenied, match="did not authorize"):
        host_authorize("fake_echo", {}, ceiling=EVERY, authorized=(SCOPE_READ,), federated_scope=SCOPE_WRITE)


def test_malformed_wire_scopes_are_treated_as_none():
    assert wire_scopes([SCOPE_READ]) == (SCOPE_READ,)
    assert wire_scopes([]) == ()
    for bad in (None, "computer:read", [1], {"computer:read": True}, ["x"] * (len(ALL_SCOPES) + 1)):
        assert wire_scopes(bad) is None


def test_gateway_announces_call_scopes():
    assert FEATURE_CALL_SCOPES in GATEWAY_FEATURES


# ------------------------------------------------------------------ end to end


def test_ceiling_hides_tools_and_refuses_calls_the_gateway_authorized(tmp_path, workspace):
    """Token and registry record hold every scope; the device's own config allows only computer:read."""

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw, host_scopes=[SCOPE_READ]):
            conn = gw.hub.connection(DEVICE)
            advertised = set(conn.tools)
            policy = conn.policy
            async with mcp(gw) as client:
                listed = {t.name for t in await client.list_tools()}
                await client.call_tool("read_file", {"path": "docs/notes.md", "device": DEVICE})
            # A gateway that ignores what the device advertised, and authorizes everything, still fails.
            conn.tools = conn.tools | {"run_command", "write_file"}
            with pytest.raises(RemoteDenied, match=r"own scope policy.*needs computer:execute"):
                await gw.hub.call(DEVICE, "run_command", {"command": HI, "cwd": "work"}, authorized(gw, "run_command"))
            with pytest.raises(RemoteDenied, match=r"own scope policy.*needs computer:write"):
                await gw.hub.call(
                    DEVICE, "write_file", {"path": "work/x.txt", "content": "x"}, authorized(gw, "write_file")
                )
        return advertised, policy, listed

    advertised, policy, listed = asyncio.run(scenario())
    assert "read_file" in advertised and not {"run_command", "write_file", "kill_process"} & advertised
    assert policy["scopes"] == [SCOPE_READ]  # shown in list_devices
    assert "read_file" in listed and "run_command" not in listed and "write_file" not in listed
    assert not (workspace / "work" / "x.txt").exists()
    assert [e["tool"] for e in agent_events(tmp_path, "denied")] == ["run_command", "write_file"]
    assert [e["tool"] for e in agent_events(tmp_path, "started")] == ["read_file"]


def test_gateway_check_bypassed_is_refused_by_the_device(tmp_path, workspace, monkeypatch):
    """Acceptance criterion 1: with the gateway's authorization skipped, the device still refuses."""

    def bypass(self, name, device, arguments=None):
        return "bypassed", {}, ()  # authorizes nothing, checks nothing

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            monkeypatch.setattr(server_mod.ComputerPolicyMiddleware, "_check", bypass)
            async with mcp(gw, scopes=(SCOPE_READ,)) as client:
                with pytest.raises(ToolError, match="did not authorize"):
                    await client.call_tool("run_command", {"command": HI, "cwd": "work", "device": DEVICE})
            # A call with no authorization at all (a code path that never ran the checks).
            with pytest.raises(RemoteDenied, match="carries no authorization"):
                await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, None)

    asyncio.run(scenario())
    denied = agent_events(tmp_path, "denied")
    assert [e["tool"] for e in denied] == ["run_command", "read_file"]
    assert not agent_events(tmp_path, "started")


def test_device_resolves_argument_scopes_even_if_the_gateway_does_not(tmp_path, workspace, monkeypatch):
    """Version skew: the gateway resolves base scopes only; the device knows the argument rule."""
    _secret_rule(monkeypatch)
    (workspace / "docs" / "secret.txt").write_text("s", encoding="utf-8")
    monkeypatch.setattr(server_mod, "resolve_call", lambda tool, arguments=None: (authz.tool_scopes(tool), {}))

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            async with mcp(gw) as client:  # holds every scope, but the gateway authorizes only computer:read
                with pytest.raises(ToolError, match="missing computer:execute"):
                    await client.call_tool("read_file", {"path": "@secret", "device": DEVICE})
                # Not normalized by this gateway; the device normalizes it and runs with that value.
                ok = await client.call_tool("read_file", {"path": "@notes", "device": DEVICE})
            return ok

    ok = asyncio.run(scenario())
    assert ok.structured_content["content"].startswith("alpha")
    assert [e["tool"] for e in agent_events(tmp_path, "denied")] == ["read_file"]


def test_gateway_and_device_agree_when_both_resolve_argument_scopes(tmp_path, workspace, monkeypatch):
    _secret_rule(monkeypatch)
    (workspace / "docs" / "secret.txt").write_text("s", encoding="utf-8")

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            async with mcp(gw) as client:
                allowed = await client.call_tool("read_file", {"path": " @secret ", "device": DEVICE})
            async with mcp(gw, scopes=(SCOPE_READ,)) as limited:
                with pytest.raises(ToolError, match="not authorized"):  # denied at the gateway first
                    await limited.call_tool("read_file", {"path": "docs/secret.txt", "device": DEVICE})
            return allowed

    assert asyncio.run(scenario()).structured_content["content"] == "s"
    assert not agent_events(tmp_path, "denied")  # the gateway's denial never reached the device


def test_device_with_a_gateway_that_predates_call_scopes(tmp_path, workspace, monkeypatch):
    """An older gateway sends no scopes and does not announce them: the device's ceiling still applies."""
    monkeypatch.setattr(hub_mod, "GATEWAY_FEATURES", (FEATURE_TOOL_UPDATES,))

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, host_scopes=[SCOPE_READ]
        ) as remote:
            assert FEATURE_CALL_SCOPES not in remote.agent._gateway_features
            result = await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, None)
            gw.hub.connection(DEVICE).tools |= {"run_command"}
            with pytest.raises(RemoteDenied, match="own scope policy"):
                await gw.hub.call(DEVICE, "run_command", {"command": HI, "cwd": "work"}, None)
            return result

    assert asyncio.run(scenario())["content"].startswith("alpha")


def test_federated_tools_outside_the_ceiling_are_not_offered_or_run(tmp_path, workspace):
    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(
            tmp_path, workspace, gw, host_scopes=[SCOPE_READ], mcp_servers=fake_section()
        ) as remote:
            offered = set(gw.hub.connection(DEVICE).federated)
            local = set(remote.agent.engine.federated)
            scope = remote.agent.engine.federated["fake_echo"].scope
            with pytest.raises(HostScopeDenied, match="own scope policy"):
                remote.agent._authorize("fake_echo", {"text": "x"}, list(ALL_SCOPES))
        return offered, local, scope

    offered, local, scope = asyncio.run(scenario())
    assert scope != SCOPE_READ and FAKE_TOOLS <= local  # the server runs, its tools need more than read
    assert not offered  # so none is offered to the gateway


def test_gateway_refuses_multi_scope_and_argument_calls_to_an_agent_without_its_own_check(tmp_path, workspace, monkeypatch):
    """An agent that predates 1.1b reports no ceiling; the gateway must not rely on it for these calls."""
    _secret_rule(monkeypatch)

    async def scenario():
        async with gateway(tmp_path) as gw, connected_agent(tmp_path, workspace, gw):
            conn = gw.hub.connection(DEVICE)
            assert conn.enforces_scopes
            conn.policy = {k: v for k, v in conn.policy.items() if k != "scopes"}  # as an older agent reports
            with pytest.raises(RemoteDenied, match="does not check scopes itself"):
                await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, authorized(gw, "read_file", (SCOPE_READ,)))
            monkeypatch.delitem(ARGUMENT_SCOPES, "read_file")
            with pytest.raises(RemoteDenied, match="does not check scopes itself"):
                await gw.hub.call(
                    DEVICE, "run_command", {"command": HI, "cwd": "work"},
                    authorized(gw, "run_command", scopes=(SCOPE_EXECUTE, SCOPE_PROCESS)),
                )
            # Single-scope calls without an argument rule still work, as before.
            return await gw.hub.call(DEVICE, "read_file", {"path": "docs/notes.md"}, authorized(gw, "read_file", (SCOPE_READ,)))

    assert asyncio.run(scenario())["content"].startswith("alpha")
    assert [e["tool"] for e in agent_events(tmp_path, "requested")] == ["read_file"]
