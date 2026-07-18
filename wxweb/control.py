"""Control commands for the Protege WX web-programming protocol.

Every operation here is an *action* the panel performs immediately: arm/disarm
an area, lock/unlock a door, bypass an input, switch an output, run a service,
and so on. On the wire they are all:

    Command&Type=Control&SubType=<SubType>&RecId=<id>&Command=<n>[&Data1=][&Data2=]

`WXClient.query` supplies the crypto and the trailing "&Sequence=" suffix; these
functions only build the payload string, send it, and interpret the reply
("OK" == done). Because they all change live state, **every** function in this
module is destructive — see `DESTRUCTIVE`. The CLI should confirm (and, using
`resolve_name`, echo the target's name) before invoking any of them.
"""
from __future__ import annotations

import datetime

from .client import WXClient, WXError

# ─── control SubTypes ───
# Most map to a record table; RESET_ANTIPASSBACK and RTC are pseudo-tables the
# firmware accepts only under Type=Control.
AREAS = "GXT_AREAS_TBL"
DOORS = "GXT_DOORS_TBL"
INPUTS = "GXT_INPUTS_TBL"
OUTPUTS = "GXT_PGMS_TBL"
PROGRAMMABLE_FUNCTIONS = "GXT_PROGRAMMABLEFUNCTIONS_TBL"
SERVICES = "GXT_SERVICES_TBL"
SALTO_DOORS = "GXT_SALTODOORS_TBL"
FLOORS = "GXT_FLOORS_TBL"
RESET_ANTIPASSBACK = "RESET_ANTIPASSBACK"
RTC = "RTC"

# ─── command-code registry (verb integer per SubType) ───
# The CLI can read this to offer a generic `control <table> <recid> <verb>`.
COMMANDS: dict[str, dict[str, int]] = {
    AREAS: {
        "disarm": 0, "disarm24": 1, "arm": 3, "force_arm": 4,
        "arm_instant": 5, "force_arm_instant": 6, "walk_test_enable": 7,
        "walk_test_disable": 8, "silence": 9, "arm_stay": 10, "arm24": 11,
    },
    DOORS: {
        "lock": 0, "unlock": 1, "unlock_latched": 2, "allow_entry": 3,
        "allow_exit": 4, "allow_entry_exit": 5, "clear_lockout": 6,
        "deny_entry_exit": 9,
    },
    INPUTS: {
        "remove_bypass": 0, "bypass_until_disarm": 1, "bypass_permanent": 2,
    },
    OUTPUTS: {
        "off": 0, "on": 1, "on_timed": 2,
    },
    PROGRAMMABLE_FUNCTIONS: {
        "stop": 0, "start": 1,
    },
    SERVICES: {
        "stop": 0, "start": 1,
    },
    SALTO_DOORS: {
        "open": 0, "emergency_open": 1, "emergency_close": 2,
        "cancel_emergency": 3,
    },
    FLOORS: {  # note: Unlock is 2, UnlockTimed is 1 (not sequential)
        "lock": 0, "unlock_timed": 1, "unlock": 2,
    },
}

# Arm modes as the CLI names them → area Command code. `home`/`stay` and
# `night`/`instant` are aliases for the same verb.
ARM_MODES: dict[str, int] = {
    "away": 3,
    "home": 10,
    "stay": 10,
    "night": 5,
    "instant": 5,
    "force": 4,
    "force_instant": 6,
    "disarm": 0,
}

# The panel stores a timed duration as a uint16 count of seconds.
MAX_TIMED_SECONDS = 65535


def _cap_seconds(seconds: int) -> int:
    """Clamp a seconds value into the panel's 0..65535 uint16 range."""
    return max(0, min(int(seconds), MAX_TIMED_SECONDS))


def timed_seconds(hours: int = 0, minutes: int = 0, seconds: int = 0) -> int:
    """Convert HH:MM:SS to the panel's timed-duration seconds (capped at 65535)."""
    return _cap_seconds(hours * 3600 + minutes * 60 + seconds)


# ─── the one primitive every helper below is built on ───

def control(
    client: WXClient,
    subtype: str,
    recid=None,
    command=None,
    data1=None,
    data2=None,
) -> bool:
    """Send one Control command and return True, or raise WXError with the reply.

    `recid`/`command`/`data1`/`data2` are omitted from the wire when None, so the
    same builder serves ordinary `RecId&Command` verbs, the floor split
    (`RecId`=car, `Data1`=floor, `Data2`=seconds) and the RecId-less RTC clock set.
    A value of 0 is a real code and is always sent.
    """
    parts = [f"Command&Type=Control&SubType={subtype}"]
    if recid is not None:
        parts.append(f"RecId={recid}")
    if command is not None:
        parts.append(f"Command={command}")
    if data1 is not None:
        parts.append(f"Data1={data1}")
    if data2 is not None:
        parts.append(f"Data2={data2}")
    payload = "&".join(parts)

    reply = client.query(payload)
    if reply.strip() == "OK":
        return True
    raise WXError(
        f"control {subtype} RecId={recid} Command={command} "
        f"was not accepted: {reply!r}"
    )


# ─── areas ───

def arm_area(client: WXClient, recid, mode: str = "away") -> bool:
    """Arm an area. `mode` is a key of ARM_MODES (away/home/night/force/...)."""
    try:
        command = ARM_MODES[mode.lower()]
    except KeyError:
        raise WXError(
            f"unknown arm mode {mode!r}; valid modes: {sorted(ARM_MODES)}"
        )
    return control(client, AREAS, recid, command)


def disarm_area(client: WXClient, recid) -> bool:
    return control(client, AREAS, recid, 0)


def silence_area(client: WXClient, recid) -> bool:
    """Silence a sounding alarm on an area (does not disarm)."""
    return control(client, AREAS, recid, 9)


def walk_test_enable(client: WXClient, recid) -> bool:
    return control(client, AREAS, recid, 7)


def walk_test_disable(client: WXClient, recid) -> bool:
    return control(client, AREAS, recid, 8)


# ─── doors ───

def lock_door(client: WXClient, recid) -> bool:
    return control(client, DOORS, recid, 0)


def unlock_door(client: WXClient, recid) -> bool:
    return control(client, DOORS, recid, 1)


# ─── inputs ───

def bypass_input(client: WXClient, recid, *, permanent: bool = False) -> bool:
    """Bypass an input until the next disarm, or permanently if `permanent`."""
    return control(client, INPUTS, recid, 2 if permanent else 1)


def unbypass_input(client: WXClient, recid) -> bool:
    return control(client, INPUTS, recid, 0)


# ─── outputs / PGMs ───

def output_on(client: WXClient, recid) -> bool:
    return control(client, OUTPUTS, recid, 1)


def output_off(client: WXClient, recid) -> bool:
    return control(client, OUTPUTS, recid, 0)


def output_on_timed(client: WXClient, recid, seconds: int) -> bool:
    """Turn an output on for `seconds` (clamped to 65535), then auto-off."""
    return control(client, OUTPUTS, recid, 2, data1=_cap_seconds(seconds))


# ─── programmable functions ───

def pf_start(client: WXClient, recid) -> bool:
    return control(client, PROGRAMMABLE_FUNCTIONS, recid, 1)


def pf_stop(client: WXClient, recid) -> bool:
    return control(client, PROGRAMMABLE_FUNCTIONS, recid, 0)


# ─── services ───

def service_start(client: WXClient, recid) -> bool:
    return control(client, SERVICES, recid, 1)


def service_stop(client: WXClient, recid) -> bool:
    return control(client, SERVICES, recid, 0)


# ─── SALTO doors ───

def salto_open(client: WXClient, recid) -> bool:
    return control(client, SALTO_DOORS, recid, 0)


def salto_emergency_open(client: WXClient, recid) -> bool:
    return control(client, SALTO_DOORS, recid, 1)


def salto_emergency_close(client: WXClient, recid) -> bool:
    return control(client, SALTO_DOORS, recid, 2)


def salto_cancel_emergency(client: WXClient, recid) -> bool:
    return control(client, SALTO_DOORS, recid, 3)


# ─── floors / elevators ───
# RecId is the elevator car; Data1 is the floor; timed adds Data2=seconds.

def floor_lock(client: WXClient, elevator_car_id, floor_id) -> bool:
    return control(client, FLOORS, elevator_car_id, 0, data1=floor_id)


def floor_unlock(client: WXClient, elevator_car_id, floor_id) -> bool:
    return control(client, FLOORS, elevator_car_id, 2, data1=floor_id)


def floor_unlock_timed(
    client: WXClient, elevator_car_id, floor_id, seconds: int
) -> bool:
    return control(
        client, FLOORS, elevator_car_id, 1,
        data1=floor_id, data2=_cap_seconds(seconds),
    )


# ─── misc pseudo-tables ───

def reset_antipassback(client: WXClient, user_id) -> bool:
    """Clear a user's anti-passback region so they can re-enter."""
    return control(client, RESET_ANTIPASSBACK, user_id, 0)


def set_clock(client: WXClient, when: "datetime.datetime | str | None" = None) -> bool:
    """Set the controller's real-time clock.

    `when` may be a datetime (local, no timezone on the wire), an already
    formatted "YYYY-MM-DDThh:mm:ss" string, or None to use the host's now().
    """
    if when is None:
        when = datetime.datetime.now()
    stamp = when.strftime("%Y-%m-%dT%H:%M:%S") if isinstance(when, datetime.datetime) else str(when)
    return control(client, RTC, data1=stamp)


# ─── helpers for the CLI ───

def resolve_name(client: WXClient, table: str, recid) -> str | None:
    """Return a record's display name (for confirmation prompts), or None.

    Uses List (`client.list_records`), so `table` must be a real record table
    (e.g. GXT_AREAS_TBL, GXT_DOORS_TBL) — not the RTC/RESET_ANTIPASSBACK
    pseudo-tables.
    """
    return client.list_records(table).get(str(recid))


# Every operation in this module changes live panel state — the CLI must treat
# all of them as requiring confirmation.
DESTRUCTIVE: frozenset[str] = frozenset({
    "control",
    "arm_area", "disarm_area", "silence_area",
    "walk_test_enable", "walk_test_disable",
    "lock_door", "unlock_door",
    "bypass_input", "unbypass_input",
    "output_on", "output_off", "output_on_timed",
    "pf_start", "pf_stop",
    "service_start", "service_stop",
    "salto_open", "salto_emergency_open", "salto_emergency_close",
    "salto_cancel_emergency",
    "floor_lock", "floor_unlock", "floor_unlock_timed",
    "reset_antipassback", "set_clock",
})
