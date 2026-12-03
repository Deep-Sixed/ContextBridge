# Phase 1 — Native system administration (design)

Status: **design for review**. This document sets the design and acceptance criteria only. Implementation, permission changes, agent upgrades and deployment each need separate approval.

## Goal

Give AI clients typed, audited tools for services, scheduled tasks, logs and the Windows registry. Today the only way to do these things is `run_command` (`computer:execute`), which grants far more than inspecting a service or reading a log needs. The tools must let an owner grant less than `computer:execute`, and must never become a way around it.

Background: the review of winremote-mcp (v0.4.24) is a functional reference and a security case study, not a dependency. Its failures shaped several rules below: PowerShell built from strings, "read-only" taken to mean "safe", and cancellation that did not stop work.

## Principles

1. **Several required scopes are combined with AND.** A tool that needs `admin:write` and `computer:execute` is denied unless the caller holds both, on that device, through every layer (token, OAuth grant, device registry record).
2. **Anything that can start a program counts as `computer:execute`.** Creating a scheduled task, changing a service's binary or start configuration, and writing the registry (Run keys, Image File Execution Options, service `ImagePath`) can all start arbitrary programs. They require `computer:execute` in addition to `admin:write`.
3. **Read-only does not mean safe.** Registry values, the Security log and some service configurations can hold secrets, so they get their own scopes rather than riding on `computer:read`.
4. **Desktop control is equivalent to execution.** `desktop:act` (phase 4) is described on the consent screen and in the security docs as equivalent to `computer:execute`.
5. **Nothing is gained by default.** New scopes are off by default, existing grants and configs do not gain them, and every new tool also needs the host to opt in.
6. **Native APIs or argument lists, never shell strings.** No tool builds PowerShell, `cmd` or `sh` text from caller input.
7. **No elevation.** The agent keeps its current account. An operation that account cannot perform fails with a clear error; ContextBridge never elevates to complete it.

## Scope model

Six existing scopes plus six new ones, 12 in total.

| Existing | New |
|---|---|
| `computer:read` | `logs:read` |
| `computer:write` | `logs:security` |
| `computer:execute` | `registry:read` |
| `computer:process` | `admin:write` |
| `desktop:observe` | `desktop:act` (phase 4) |
| `media:discover` | `network:diagnose` (later phase) |

A scope is added to `ALL_SCOPES` (`src/contextbridge/computer/scopes.py`) in the same change as the first tool that needs it, so the consent screen never offers a permission that does nothing. Phase 1 adds `logs:read`, `logs:security`, `registry:read` and `admin:write`.

Consent-screen descriptions (`SCOPE_DESCRIPTIONS`, `oauth/provider.py`):

| Scope | Description |
|---|---|
| `logs:read` | Read system and application logs |
| `logs:security` | Read the security log (sign-ins, privilege use) |
| `registry:read` | Read registry values, which may include stored secrets |
| `admin:write` | Start and stop services. Changing configuration also needs "Run commands" |
| `desktop:act` | Control the mouse, keyboard and applications. **As powerful as running commands** |
| `network:diagnose` | Ping and test connections to hosts the device's owner allows |

## Authorization matrix

| Operation | Tool | Required scopes (all) |
|---|---|---|
| List services | `list_services` | `computer:read` |
| Get one service | `get_service` | `computer:read` |
| List scheduled tasks | `list_scheduled_tasks` | `computer:read` |
| Read system/application logs | `read_logs` (`log` ≠ security) | `logs:read` |
| Read security log | `read_logs` (`log` = security) | `logs:read` + `logs:security` |
| Read registry value or key | `read_registry` | `registry:read` |
| Start/stop an existing service | `start_service`, `stop_service` | `admin:write` |
| Change a service's start type | `set_service_start_type` | `admin:write` + `computer:execute` |
| Create, change or delete a scheduled task | `create_scheduled_task`, `delete_scheduled_task` | `admin:write` + `computer:execute` |
| Write or delete a registry value | `write_registry` | `admin:write` + `computer:execute` |
| Desktop interaction (phase 4) | — | `desktop:act` |
| Network diagnostics (later phase) | — | `network:diagnose` |

`read_logs` needs `logs:security` only when it reads the security log, so the check depends on an argument value. The engine resolves the required scopes from the tool and that argument before any check runs, and the same function is used at the gateway and on the host.

## Platform mapping

Tool names are the same on both platforms. A tool is advertised only where the installed agent implements it and the host policy enables it. Agents already report their tool list to the gateway, so a device that lacks a tool never offers it.

| Tool | Windows | Linux |
|---|---|---|
| `list_services`, `get_service` | Service Control Manager (`advapi32` via `ctypes`) | systemd |
| `start_service`, `stop_service` | Service Control Manager | systemd |
| `set_service_start_type` | `ChangeServiceConfigW` (start type only) | `systemctl enable` / `disable` |
| `list_scheduled_tasks` | Task Scheduler | systemd timers; cron (`/etc/crontab`, `/etc/cron.d`, the agent user's crontab) |
| `create_scheduled_task`, `delete_scheduled_task` | Task Scheduler | systemd user timers (phase 1b, see open questions) |
| `read_logs` | Windows Event Log API (`wevtapi` `EvtQuery`) | journald |
| `read_registry`, `write_registry` | `winreg` | not offered |

**Open decision: how far to go native.** The approved direction is native APIs. ContextBridge has no Windows-only or D-Bus dependency today, and `hardware.py` already calls system tools with argument lists (never a shell). Options:

- **Windows SCM and Event Log:** `ctypes` against `advapi32`/`wevtapi`. No new dependency. Recommended.
- **Windows Task Scheduler:** a COM interface. Either add `pywin32` (Windows-only environment marker) or call `schtasks.exe /Query /XML` and `/Create /XML <file>` with an argument list. Recommendation: `schtasks.exe` with XML for phase 1 and no new dependency; revisit if it proves limiting.
- **Linux systemd and journald:** D-Bus needs a new dependency (`jeepney` or `dbus-fast`). Alternatively `systemctl show --property=…` and `journalctl -o json` with argument lists and parsed output. Recommendation: argument lists for phase 1, matching `hardware.py`; D-Bus later if needed.

Either way: no shell, no string interpolation into a command, and every caller-supplied name is validated against a strict pattern before use (service and unit names, task paths, registry paths).

## Host policy (second enforcement layer)

Each device's own config must opt in, in a new `admin:` section of `agent.yaml` / `computer.yaml`, parsed beside `desktop:` and `hardware:` in `ComputerPolicy` (`policy.py`) and checked in `available_tools` (`dispatch.py`). Everything defaults to off, including the tools that only need `computer:read`, so upgrading an agent changes nothing until its owner opts in.

```yaml
admin:
  services: read            # off | read | control (start/stop) | configure (+ start type)
  scheduled_tasks: read     # off | read | manage
  logs:
    read: true
    security: false
    max_entries: 200        # per call, capped at 1000
  registry:
    read: true
    write: false
    read_paths:             # allowlist of key prefixes; nothing outside is readable
      - HKCU\Software
      - HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall
    write_paths: []         # allowlist for write_registry
```

Registry rules that the host enforces whatever `read_paths` says:

- `HKLM\SAM`, `HKLM\SECURITY`, `HKLM\SYSTEM\CurrentControlSet\Control\Lsa` and the `Winlogon` values `DefaultPassword` / `AutoAdminLogon` are always denied.
- Paths are normalized (root aliases, case, separators) before matching, and a prefix matches only on a `\` boundary.
- `REG_BINARY` data is returned as hex, capped at 64 KB; a key listing returns at most 500 values.

Services and tasks:

- `services: control` may name `deny` and `allow` lists of service/unit names. ContextBridge's own agent service and the remote-access services it depends on (for example `tailscaled`, `sshd`, `TermService`) are on a built-in deny list for `stop_service`, so a client cannot cut off the owner's access.
- Created scheduled tasks run as the agent's own account (never `SYSTEM` or another user), live under a `\ContextBridge\` task folder, and `delete_scheduled_task` may only delete tasks in that folder.

## Privileges

The agent runs as the logged-in user (`install-agent.ps1`'s at-logon task, or a user service on Linux). Without elevation:

- Most Windows services cannot be started or stopped, and the security log is readable only by administrators or members of *Event Log Readers*.
- On Linux, system units need polkit authorization, and other users' journal entries need membership in `systemd-journal` or `adm`.

ContextBridge does not elevate. The tools report "access denied by the operating system" distinctly from "denied by ContextBridge policy", and the documentation explains how an owner can grant narrow rights (a per-service DACL via `sc sdset`, *Event Log Readers* membership, a polkit rule for named units). The same rule applies to phase 2's RDP session reconnection: it stays conditional until its privilege requirement is verified, and is not a reason to elevate the agent.

## Limits

| Limit | Value |
|---|---|
| Call deadline | the existing tool timeout; the work is actually stopped when it expires (not just abandoned) |
| `list_services` / `list_scheduled_tasks` | at most 1,000 entries, with `filter` and paging |
| `read_logs` | at most `admin.logs.max_entries` (≤ 1,000) per call, messages truncated to 4 KB each, total response ≤ 1 MB |
| `read_registry` | at most 500 values, each ≤ 64 KB |
| Argument size | the existing `MAX_ARGUMENT_BYTES` |

## Gateway changes

1. `TOOL_SCOPES` (`server.py`) becomes `dict[str, tuple[str, ...]]`, with a function for argument-dependent requirements (`read_logs`). Every place that checks a scope checks all of them, and denial messages name each missing scope:
   - `token_authorizer`
   - `_Router.check` (registry record)
   - `_check_grant` (per-device OAuth grant)
   - the tool-listing filter, so a tool is listed only when every scope is held
2. Federated tools keep their single configured scope. The docs warn host owners not to map a write-capable federated tool to a read scope.
3. The gateway must ignore, not fail on, a tool an agent reports that the gateway does not know. To verify: `_Router.check` currently indexes `TOOL_SCOPES[tool]`. Gateways are upgraded before agents, as for federation.

## Backward compatibility

| Place | Today | Change |
|---|---|---|
| Static token: `auth.scopes` default (`load_scopes`, `server.py`) | `ALL_SCOPES` | default to the six pre-phase-1 scopes; new scopes only when listed |
| Device pairing: `contextbridge-admin pair --scopes` default (`admin.py`) | `ALL_SCOPES` | same legacy default |
| OAuth `remote.allow_scopes` | `[computer:read]` | unchanged; new scopes are grantable only when the owner adds them |
| Existing OAuth grants and device records | explicit scope lists | unchanged; they never gain new scopes. Reauthorization is the only way to add them |
| Clients registered before phase 1 | registered scope string | may not request new scopes until they register again; acceptable, since it fails closed |
| Consent screen | pre-checks `computer:read` | new scopes are never pre-checked |

## Audit

Admin tools use the existing `requested` → `started` → `completed` audit on gateway and device. Because arguments are logged only as a size and hash, admin tools also record a `target` field: the service or unit name, task path, log name, or registry key and value name. Registry data, task command lines and log contents are never logged. A denial records which scopes were missing, and whether policy or the operating system refused.

## Acceptance criteria

1. Unauthorized calls are denied at the gateway before anything is sent to a device, and the host denies them again if they arrive anyway (tested with a gateway check bypassed).
2. Every scope combination in the matrix is tested: each tool with each required scope missing in turn, at each layer (token, grant per device, registry record). Holding `admin:write` without `computer:execute` never allows a task creation, service configuration change or registry write.
3. `read_logs` for the security log is denied with `logs:read` alone, including different spellings of the log name (`Security`, `security`, `SECURITY`).
4. Registry path normalization tests: aliases (`HKLM` / `HKEY_LOCAL_MACHINE`), case, forward slashes, trailing separators and prefix confusion (`HKCU\Software2` against `HKCU\Software`). The always-denied keys stay denied even if listed in `read_paths`.
5. A config written before phase 1 (static token without `auth.scopes`, existing grants, existing device records) has exactly the same tools and scopes after upgrading.
6. No new tool is advertised on an upgraded agent until its host policy opts in, and none appears on a platform that does not implement it.
7. Limits hold: oversized results are truncated or paged, and a call past its deadline is stopped with its work ended.
8. No subprocess call in the new code uses a shell or builds a command string from caller input (enforced by a test that scans for it).
9. Existing filesystem roots, `secret_paths` and the credential-stripped environment are unchanged.
10. Admin operations appear in the audit log with `target`, and without registry data, task commands or log contents.
11. The CI suite runs on Ubuntu and Windows; Windows-only behaviour is unit-tested through the `windows` flag pattern of `oscompat.py`, with a Windows integration test where CI allows.

## Out of scope for phase 1

- `desktop:act`, screenshots, OCR, session reconnection (phases 2–4).
- `network:diagnose` tools. When they come: targets are limited to an allowlist in host policy, private and loopback addresses are blocked unless listed, the address checked is the address connected to (no second DNS lookup), and arguments are never passed through as flags.
- Changing a service's binary path or account. If ever needed, it requires `admin:write` + `computer:execute` like any other configuration that can start programs.
- Running winremote-mcp anywhere but an isolated Windows test machine.

## Open questions

1. Native depth: confirm `ctypes` for SCM/Event Log and argument lists for Task Scheduler (`schtasks.exe` XML) and systemd/journald, versus adding `pywin32` and a D-Bus library.
2. Should task creation on Linux (systemd user timers) ship in phase 1 or follow as 1b?
3. Is the built-in service deny list for `stop_service` enough, or should `services: control` also require an explicit allowlist?
4. Should `admin:write` alone be enough to start and stop services, or should starting a service (which runs its configured program) also need `computer:execute`? This design treats it like the existing `enable_device`/`disable_device` decision in reverse: it runs only what the owner already installed, so `admin:write` alone.
