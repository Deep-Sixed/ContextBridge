"""Milestone 1.1 (docs/phase-1-system-admin-design.md): scope enforcement and backward compatibility.

- LEGACY_SCOPES is a fixed literal, and every default that once meant "all scopes" uses it, so a
  scope added to ALL_SCOPES later is never handed to an existing config, pairing or client.
- Several required scopes are combined with AND at every layer: token, remote cap, per-device
  grant, device registry record.
- Argument scopes never affect listing; a call that needs one the caller lacks is denied at the
  gateway, before anything reaches a device, and audited.
- A tool the gateway does not know (a newer agent's) fails closed without disturbing known tools.
"""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import anyio
import pytest
import yaml
from fastmcp import Client
from fastmcp.exceptions import ToolError

from contextbridge.computer import server as server_mod
from contextbridge.computer.audit import ComputerAuditLog
from contextbridge.computer.federation import tools_from_wire
from contextbridge.computer.scopes import (
    ALL_SCOPES,
    LEGACY_SCOPES,
    SCOPE_EXECUTE,
    SCOPE_READ,
    SCOPE_WRITE,
)
from contextbridge.computer.server import (
    ARGUMENT_SCOPES,
    TOOL_SCOPES,
    AuthorizationError,
    DeviceRouter,
    as_scopes,
    create_computer_server,
    load_scopes,
    required_scopes,
    token_authorizer,
    tool_scopes,
)
from contextbridge.remote.hub import unknown_tool_names

NEW_SCOPE = "logs:read"  # stands in for a scope a later milestone adds


def allow_scopes(*scopes: str):
    """Authorizer standing in for a bearer token that carries ``scopes`` (every needed scope required)."""

    def authorize(tool: str, scope=None) -> str:
        needs = as_scopes(scope) or tool_scopes(tool)
        if not needs or any(s not in scopes for s in needs):
            raise AuthorizationError(f"Token is not authorized for '{tool}'.")
        return "test-client"

    return authorize


@pytest.fixture
def audit_path(tmp_path: Path) -> Path:
    return tmp_path / "audit" / "computer.audit.jsonl"


@pytest.fixture
def audit(audit_path: Path) -> ComputerAuditLog:
    return ComputerAuditLog(audit_path, echo=False)


@pytest.fixture
def with_new_scope(monkeypatch):
    """ALL_SCOPES as it will be once a later milestone adds a scope."""
    extended = (*ALL_SCOPES, NEW_SCOPE)
    monkeypatch.setattr(server_mod, "ALL_SCOPES", extended)
    return extended


def events(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def run(server, fn):
    async def inner():
        async with Client(server) as client:
            return await fn(client)

    return anyio.run(inner)


# ------------------------------------------------------------------ legacy defaults


def test_legacy_scopes_is_the_fixed_pre_phase_1_set():
    assert LEGACY_SCOPES == (
        "computer:read",
        "computer:write",
        "computer:execute",
        "computer:process",
        "desktop:observe",
        "media:discover",
    )
    assert isinstance(LEGACY_SCOPES, tuple)
    assert set(LEGACY_SCOPES) <= set(ALL_SCOPES)


def test_static_token_default_does_not_gain_new_scopes(with_new_scope):
    assert load_scopes({}) == LEGACY_SCOPES
    assert load_scopes({"auth": {}}) == LEGACY_SCOPES
    assert NEW_SCOPE not in load_scopes({})
    # A new scope is granted only when the config names it.
    assert load_scopes({"auth": {"scopes": [SCOPE_READ, NEW_SCOPE]}}) == (SCOPE_READ, NEW_SCOPE)


def test_pairing_without_scopes_gets_the_legacy_set(tmp_path, capsys, monkeypatch):
    from contextbridge.remote import admin
    from contextbridge.remote.registry import DeviceRegistry

    monkeypatch.setattr(admin, "ALL_SCOPES", (*ALL_SCOPES, NEW_SCOPE))
    config = tmp_path / "gateway.yaml"
    config.write_text(
        yaml.safe_dump({"agents": {"enabled": True, "port": 8792, "registry": "devices.json"}}), encoding="utf-8"
    )
    admin.main(["--config", str(config), "pair", "laptop"])
    assert f"Scopes:  {', '.join(LEGACY_SCOPES)}" in capsys.readouterr().out
    pending = DeviceRegistry(tmp_path / "devices.json").pending_enrollments()
    assert [e["scopes"] for e in pending] == [list(LEGACY_SCOPES)]


def test_oauth_client_registration_defaults_to_the_legacy_set(tmp_path):
    from contextbridge.oauth.provider import ContextBridgeOAuthProvider, RemoteSettings
    from contextbridge.oauth.store import OAuthStore

    settings = RemoteSettings(
        public_url="https://cb.example.com",
        allow_scopes=(SCOPE_READ,),
        allow_devices=("local",),
        allowed_redirect_hosts=("claude.ai",),
    )
    store = OAuthStore(tmp_path / "oauth.json")
    provider = ContextBridgeOAuthProvider(
        settings, store, ComputerAuditLog(tmp_path / "a.jsonl", echo=False), offered_devices=lambda: ["local"]
    )
    options = provider.client_registration_options
    assert options.default_scopes == list(LEGACY_SCOPES)
    assert options.valid_scopes == list(ALL_SCOPES)


# ------------------------------------------------------------------ required scopes


def test_every_built_in_tool_has_base_scopes_and_unknown_tools_have_none():
    assert TOOL_SCOPES and all(isinstance(v, tuple) and v for v in TOOL_SCOPES.values())
    assert all(s in ALL_SCOPES for v in TOOL_SCOPES.values() for s in v)
    assert tool_scopes("read_file") == (SCOPE_READ,)
    assert tool_scopes("tool_from_a_newer_agent") == ()
    assert required_scopes("tool_from_a_newer_agent", {"x": 1}) == ()


def test_argument_scopes_add_to_base_and_fail_closed(monkeypatch):
    monkeypatch.setitem(
        ARGUMENT_SCOPES, "read_file", lambda args: (SCOPE_EXECUTE,) if args.get("path") == "secret" else ()
    )
    assert required_scopes("read_file", {"path": "notes"}) == (SCOPE_READ,)
    assert required_scopes("read_file", {"path": "secret"}) == (SCOPE_READ, SCOPE_EXECUTE)

    def broken(args):
        raise KeyError("boom")

    monkeypatch.setitem(ARGUMENT_SCOPES, "read_file", broken)
    assert required_scopes("read_file", {"path": "notes"}) == ()  # a broken rule denies
    monkeypatch.setitem(ARGUMENT_SCOPES, "read_file", lambda args: ("made:up",))
    assert required_scopes("read_file", {}) == ()  # an unknown scope denies


def test_token_authorizer_requires_every_scope(monkeypatch):
    import fastmcp.server.dependencies as deps

    token = SimpleNamespace(client_id="c", scopes=[SCOPE_READ])
    monkeypatch.setattr(deps, "get_access_token", lambda: token)
    assert token_authorizer("read_file") == "c"
    with pytest.raises(AuthorizationError, match=f"needs {SCOPE_EXECUTE}$|needs {SCOPE_EXECUTE}\\)"):
        token_authorizer("read_file", (SCOPE_READ, SCOPE_EXECUTE))
    with pytest.raises(AuthorizationError, match="not available"):
        token_authorizer("tool_from_a_newer_agent")
    token.scopes = [SCOPE_READ, SCOPE_EXECUTE]
    assert token_authorizer("read_file", (SCOPE_READ, SCOPE_EXECUTE)) == "c"


def test_remote_cap_requires_every_scope(monkeypatch):
    import fastmcp.server.dependencies as deps

    from contextbridge.oauth.remote import remote_authorizer

    monkeypatch.setattr(
        deps, "get_access_token", lambda: SimpleNamespace(client_id="c", scopes=[SCOPE_READ, SCOPE_EXECUTE])
    )
    authorize = remote_authorizer(SimpleNamespace(allow_scopes=(SCOPE_READ,)))
    assert authorize("read_file") == "c"
    # The token holds both, but the remote cap allows only one: denied, naming the blocked scope.
    with pytest.raises(AuthorizationError, match=SCOPE_EXECUTE):
        authorize("read_file", (SCOPE_READ, SCOPE_EXECUTE))


class _FakeHub:
    """A hub with one online remote device whose registry record carries ``scopes``."""

    def __init__(self, scopes):
        record = SimpleNamespace(scopes=list(scopes), active=True)
        conn = SimpleNamespace(tools=frozenset({"read_file"}), federated={})
        self.registry = SimpleNamespace(refresh=lambda: None, by_name=lambda name: record if name == "pc" else None)
        self.connection = lambda name: conn if name == "pc" else None

    def add_tools_listener(self, listener):
        pass


def test_device_record_must_hold_every_scope():
    router = DeviceRouter(local=None, hub=_FakeHub([SCOPE_READ]))
    router.check("pc", "read_file")  # base scope held
    with pytest.raises(AuthorizationError, match=f"needs {SCOPE_WRITE}"):
        router.check("pc", "read_file", (SCOPE_READ, SCOPE_WRITE))
    with pytest.raises(AuthorizationError, match="not available"):
        router.check("pc", "tool_from_a_newer_agent")
    DeviceRouter(local=None, hub=_FakeHub([SCOPE_READ, SCOPE_WRITE])).check("pc", "read_file", (SCOPE_READ, SCOPE_WRITE))


# ------------------------------------------------------------------ gateway behaviour


def _argument_rule(monkeypatch):
    """read_file of docs/secret.txt needs computer:execute as well (an argument scope)."""
    monkeypatch.setitem(
        ARGUMENT_SCOPES,
        "read_file",
        lambda args: (SCOPE_EXECUTE,) if str(args.get("path", "")).endswith("secret.txt") else (),
    )


def test_argument_scopes_do_not_change_listing_but_deny_the_call(policy, audit, audit_path, workspace, monkeypatch):
    _argument_rule(monkeypatch)
    (workspace / "docs" / "secret.txt").write_text("s", encoding="utf-8")
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(SCOPE_READ))

    async def calls(client):
        tools = {t.name: t for t in await client.list_tools()}
        assert "read_file" in tools  # listed on its base scope alone
        await client.call_tool("read_file", {"path": "docs/notes.md"})
        with pytest.raises(ToolError, match="not authorized"):
            await client.call_tool("read_file", {"path": "docs/secret.txt"})
        return tools["read_file"].inputSchema

    schema = run(server, calls)
    denied = [e for e in events(audit_path) if e["event"] == "denied"]
    assert len(denied) == 1 and denied[0]["tool"] == "read_file"
    # Denied at the gateway: the denied call never started.
    assert not any(e["event"] == "started" and e.get("request_id") == denied[0]["request_id"] for e in events(audit_path))

    # Every caller sees the same schema, whatever its scopes.
    full = create_computer_server(policy, audit=audit, authorize=allow_scopes(SCOPE_READ, SCOPE_EXECUTE))

    async def full_schema(client):
        return {t.name: t for t in await client.list_tools()}["read_file"].inputSchema

    assert run(full, full_schema) == schema


def test_argument_scope_held_lets_the_call_through(policy, audit, workspace, monkeypatch):
    _argument_rule(monkeypatch)
    (workspace / "docs" / "secret.txt").write_text("s", encoding="utf-8")
    server = create_computer_server(policy, audit=audit, authorize=allow_scopes(SCOPE_READ, SCOPE_EXECUTE))

    async def call(client):
        return await client.call_tool("read_file", {"path": "docs/secret.txt"})

    assert not run(server, call).is_error


def test_grant_must_hold_every_scope_on_the_device(policy, audit, workspace, monkeypatch):
    """The per-device grant check: execute is granted, but not on 'local'."""
    _argument_rule(monkeypatch)
    (workspace / "docs" / "secret.txt").write_text("s", encoding="utf-8")

    def devices(scope=None):
        return frozenset() if scope == SCOPE_EXECUTE else frozenset({"local"})

    server = create_computer_server(
        policy, audit=audit, authorize=allow_scopes(SCOPE_READ, SCOPE_EXECUTE), devices=devices
    )

    async def calls(client):
        await client.call_tool("read_file", {"path": "docs/notes.md"})
        with pytest.raises(ToolError, match=f"needs {SCOPE_EXECUTE} there"):
            await client.call_tool("read_file", {"path": "docs/secret.txt"})

    run(server, calls)


# ------------------------------------------------------------------ unknown agent tools


def test_unknown_built_in_names_are_reported_bounded_and_printable():
    known = frozenset({"read_file"})
    assert unknown_tool_names(["read_file", "list_services", "list_services", 7, None], known) == ["list_services"]
    assert unknown_tool_names("not a list", known) == []
    [name] = unknown_tool_names(["x\n" + "y" * 500], known)
    assert "\n" not in name and len(name) == 128


def test_federated_tool_with_an_unknown_scope_is_dropped_and_named():
    schema = {"type": "object", "properties": {}}
    raw = [
        {"name": "desk_snap", "server": "desk", "scope": SCOPE_READ, "input_schema": schema},
        {"name": "desk_admin", "server": "desk", "scope": "admin:write", "input_schema": schema},
    ]
    unknown: list[str] = []
    tools = tools_from_wire(raw, reserved=frozenset(), unknown_scope=unknown)
    assert set(tools) == {"desk_snap"}
    assert unknown == ["desk_admin"]
