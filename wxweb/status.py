"""Read-only live-status polling for Protege WX controllers.

A status poll is `Request&Type=Status&SubType=GXT_<TYPE>S_TBL`. The panel
replies with an `&`-joined list of `{Type}{RecId}={csv}` pairs, e.g.

    Area1=0,128,2&Area2=0,0,0&Area2147483647=0,0,0

where the trailing `2147483647` row is a sentinel placeholder (never a real
record). Each `csv` is one or more comma-separated integer status codes whose
meaning depends on the type. This module sends those requests and decodes every
record's raw code(s) into the human labels used by the controller's own web UI,
returning both so callers can render either.

Everything here is READ-ONLY: only `Request&...` verbs are emitted, never a
`Command&...`. `DESTRUCTIVE` is exposed (empty) so the CLI can treat every
feature module uniformly.
"""
from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from collections.abc import Callable

    from .client import WXClient

# The panel emits this RecId as an end/placeholder row — never a real record.
SKIP_RECID = 2147483647

# No status operation mutates the panel; exposed for CLI symmetry with the
# write-capable feature modules.
DESTRUCTIVE: frozenset[str] = frozenset()


# ─────────────────────────── decode tables ───────────────────────────
# (Ported from the WX web UI's status renderers. Keys are the raw wire codes.)

AREA_STATUS1 = {0: "24hr Disabled", 1: "Busy", 128: "24hr Enabled"}

AREA_STATUS2 = {
    0: "Disarmed", 1: "ZoneOpen", 2: "Trouble", 3: "BypassError",
    4: "BypassWarning", 5: "UserCountNotZero", 128: "Armed", 129: "ExitDelay",
    130: "EntryDelay", 131: "DisarmDelay", 132: "CodeDelay",
}

# Area "notify" is a bitfield: flag `i` is set when bit `i` (value 1<<i) is set.
# The UI picks a single primary badge by testing the bits in this priority
# order, so a returned flag list is ordered the same way (primary first).
AREA_NOTIFY_FLAGS = {
    0: "AlarmActivated", 1: "SirenActivated", 2: "AlarmsInMemory",
    3: "RemoteArmed", 4: "ForceArmed", 5: "InstantArmed", 6: "PartialArmed",
}
AREA_NOTIFY_PRIORITY = (1, 0, 2, 3, 4, 5, 6)

DOOR_LOCK = {
    0: "Locked", 1: "UnlockedByUser", 2: "UnlockedBySchedule",
    3: "UnlockedByUserTimed", 4: "UnlockedByUserLatched", 5: "UnlockedByExitDevice",
    6: "UnlockedByEntryDevice", 7: "UnlockedByOperator", 8: "UnlockedByOperatorTimed",
    9: "UnlockedByOperatorLatch", 10: "UnlockedByArea", 11: "UnlockedByFireAlarm",
    12: "LockedByCalendar", 13: "UnlockedByCalendar", 18: "LockedExtended",
    19: "LockedDownEntryAllowed", 20: "LockedDownEntryExitAllowed",
    21: "LockedDownExitAllowed", 22: "LockedDownDenied",
    23: "NotLocked", 24: "NotLocked", 255: "Unknown",
}
DOOR_POSITION = {
    0: "Closed", 1: "Open", 2: "OpenAlert", 3: "LeftOpen", 4: "ForcedOpen",
    5: "BondingFault", 255: "Unknown",
}

INPUT_STATUS = {0: "Closed", 1: "Open", 2: "Tamper", 3: "Short"}
INPUT_FUNCTION_FLAGS = {0: "Bypassed", 1: "BypassLatched", 2: "SirenLockout"}

TROUBLE_STATUS = {0: "Closed", 1: "Open"}
TROUBLE_FUNCTION_FLAGS = {0: "Bypassed", 1: "BypassLatched"}

OUTPUT_STATUS = {0: "Off", 1: "On", 2: "PulseOn", 3: "OnTimed", 4: "OnPulseTimed"}

PROGRAMMABLEFUNCTION_STATUS = {0: "Halted", 1: "Running", 2: "ProgramError"}

# 0 = Inactive; 1..7 = the currently-active period number.
SCHEDULE_STATUS = {0: "Inactive", **{n: f"Active {n}" for n in range(1, 8)}}

SERVICE_STATUS = {
    0: "Halted", 1: "Running", 2: "Failure", 3: "PortInUse",
    4: "ProgramError", 5: "OnHoldByService",
}

FLOOR_STATUS = {
    0: "Locked", 1: "UnlockedSchedule", 2: "UnlockedArea", 3: "Unlocked",
    4: "UnlockedTimed",
}


# ─────────────────────────── field helpers ───────────────────────────

def _to_int(s: str) -> int | None:
    try:
        return int(s.strip())
    except (AttributeError, TypeError, ValueError):
        return None


def _label(table: dict[int, str], code: int | None) -> str:
    if code is None:
        return "Unknown"
    return table.get(code, f"Unknown({code})")


def _bit_flags(code: int | None, flags: dict[int, str]) -> list[str]:
    """Decode a bitmask into its set flag names, in flag-index order.

    Bit `i` (value ``1 << i``) selects ``flags[i]`` — the natural equivalent of
    the UI's "reverse the binary string, index by position" idiom.
    """
    if not code:
        return []
    return [name for i, name in sorted(flags.items()) if code & (1 << i)]


def _fields(csv: str, n: int) -> list[int | None]:
    """Split a csv into exactly `n` integer codes, padding missing with None."""
    parts = [_to_int(p) for p in csv.split(",")]
    parts += [None] * (n - len(parts))
    return parts[:n]


# ─────────────────────────── per-type decoders ───────────────────────────
# Each returns the decoded field dict for one record (RecId is added by status()).

def _decode_area(csv: str) -> dict:
    s1, s2, notify = _fields(csv, 3)
    flags = []
    if notify:
        flags = [AREA_NOTIFY_FLAGS[i] for i in AREA_NOTIFY_PRIORITY if notify & (1 << i)]
    return {
        "status1_code": s1, "status1": _label(AREA_STATUS1, s1),
        "status2_code": s2, "status2": _label(AREA_STATUS2, s2),
        "notify_code": notify, "notify": flags,
        "notify_primary": flags[0] if flags else None,
    }


def _decode_door(csv: str) -> dict:
    lock, pos = _fields(csv, 2)
    return {
        "lock_code": lock, "lock": _label(DOOR_LOCK, lock),
        "position_code": pos, "position": _label(DOOR_POSITION, pos),
    }


def _decode_input(csv: str) -> dict:
    st, fn = _fields(csv, 2)
    return {
        "status_code": st, "status": _label(INPUT_STATUS, st),
        "function_code": fn, "function": _bit_flags(fn, INPUT_FUNCTION_FLAGS),
    }


def _decode_trouble(csv: str) -> dict:
    st, fn = _fields(csv, 2)
    return {
        "status_code": st, "status": _label(TROUBLE_STATUS, st),
        "function_code": fn, "function": _bit_flags(fn, TROUBLE_FUNCTION_FLAGS),
    }


def _decode_floor(csv: str) -> dict:
    # key is FloorElevator{car}; csv is floorId,status. The car id is the key's
    # trailing number (surfaced as both `recid` and `elevator` by status()).
    floor_id, st = _fields(csv, 2)
    return {
        "floor_id": floor_id,
        "status_code": st, "status": _label(FLOOR_STATUS, st),
    }


def _decode_simple(table: dict[int, str]) -> "Callable[[str], dict]":
    def decode(csv: str) -> dict:
        code = _to_int(csv.split(",")[0])
        return {"status_code": code, "status": _label(table, code)}
    return decode


# ─────────────────────────── type registry ───────────────────────────
# canonical type -> (status SubType, record decoder)

_SPEC: dict[str, tuple[str, "Callable[[str], dict]"]] = {
    "areas":                 ("GXT_AREAS_TBL", _decode_area),
    "doors":                 ("GXT_DOORS_TBL", _decode_door),
    "inputs":                ("GXT_INPUTS_TBL", _decode_input),
    "troubleinputs":         ("GXT_TROUBLEINPUTS_TBL", _decode_trouble),
    "outputs":               ("GXT_PGMS_TBL", _decode_simple(OUTPUT_STATUS)),
    "services":              ("GXT_SERVICES_TBL", _decode_simple(SERVICE_STATUS)),
    "schedules":             ("GXT_SCHEDULES_TBL", _decode_simple(SCHEDULE_STATUS)),
    "programmablefunctions": ("GXT_PROGRAMMABLEFUNCTIONS_TBL",
                              _decode_simple(PROGRAMMABLEFUNCTION_STATUS)),
    "floors":                ("GXT_FLOORS_TBL", _decode_floor),
}

# public TYPE -> SUBTYPE map and the canonical type list
SUBTYPES: dict[str, str] = {t: subtype for t, (subtype, _) in _SPEC.items()}
TYPES: tuple[str, ...] = tuple(_SPEC)

# friendly aliases the CLI may pass through to `status()`
_ALIASES = {
    "area": "areas",
    "door": "doors",
    "input": "inputs", "zone": "inputs", "zones": "inputs",
    "troubleinput": "troubleinputs", "trouble": "troubleinputs",
    "troubles": "troubleinputs",
    "output": "outputs", "pgm": "outputs", "pgms": "outputs",
    "service": "services",
    "schedule": "schedules",
    "programmablefunction": "programmablefunctions",
    "pf": "programmablefunctions", "pfs": "programmablefunctions",
    "floor": "floors", "elevator": "floors", "elevators": "floors",
}

# Replies (decrypted) that mean "no records / denied" rather than data.
_EMPTY_REPLIES = {"", "FAIL", "<NO RESPONSE>", "REQUEST FAILED"}

# {Type}{RecId} key: a non-digit prefix followed by the trailing record id.
_KEY_RE = re.compile(r"^(\D+)(\d+)$")


def _resolve_type(type: str) -> str:
    """Map a friendly name / alias / GXT subtype to a canonical type key."""
    key = str(type).strip().lower()
    if key in _SPEC:
        return key
    if key in _ALIASES:
        return _ALIASES[key]
    up = str(type).strip().upper()
    for k, subtype in SUBTYPES.items():
        if up == subtype:
            return k
    raise ValueError(
        f"unknown status type {type!r}; expected one of {', '.join(TYPES)}"
    )


def _split_pairs(raw: str):
    """Yield (prefix, recid, csv) for each real `{Type}{RecId}={csv}` pair.

    Pairs without a `=`, without a trailing numeric id, or carrying the
    sentinel RecId are skipped.
    """
    for part in raw.split("&"):
        if "=" not in part:
            continue
        key, csv = part.split("=", 1)
        m = _KEY_RE.match(key.strip())
        if not m:
            continue
        recid = int(m.group(2))
        if recid == SKIP_RECID:
            continue
        yield m.group(1), recid, csv


def status(client: "WXClient", type: str) -> list[dict]:
    """Poll live status for one record `type`; return a list of decoded dicts.

    `type` accepts a canonical name ("areas", "doors", "floors", …), a common
    alias ("pgm", "elevator", "zone", singular forms), or the GXT subtype
    string itself. Each returned dict carries `recid`, the raw status `*_code`
    value(s) and the decoded human label(s). Sentinel rows are dropped; an
    empty/denied reply yields an empty list.
    """
    key = _resolve_type(type)
    subtype, decode = _SPEC[key]
    raw = client.query(f"Request&Type=Status&SubType={subtype}")
    if raw is None or raw.strip().upper() in _EMPTY_REPLIES:
        return []

    out: list[dict] = []
    for _prefix, recid, csv in _split_pairs(raw.strip()):
        rec: dict = {"recid": recid}
        rec.update(decode(csv))
        if key == "floors":
            rec["elevator"] = recid   # the key's id is the elevator car
        out.append(rec)
    return out


# ─────────────────────────── typed helpers ───────────────────────────

def status_areas(client: "WXClient") -> list[dict]:
    return status(client, "areas")


def status_doors(client: "WXClient") -> list[dict]:
    return status(client, "doors")


def status_inputs(client: "WXClient") -> list[dict]:
    return status(client, "inputs")


def status_troubleinputs(client: "WXClient") -> list[dict]:
    return status(client, "troubleinputs")


def status_outputs(client: "WXClient") -> list[dict]:
    return status(client, "outputs")


def status_services(client: "WXClient") -> list[dict]:
    return status(client, "services")


def status_schedules(client: "WXClient") -> list[dict]:
    return status(client, "schedules")


def status_programmablefunctions(client: "WXClient") -> list[dict]:
    return status(client, "programmablefunctions")


def status_floors(client: "WXClient") -> list[dict]:
    return status(client, "floors")
