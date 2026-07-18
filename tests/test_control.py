"""Offline tests for wxweb.control.

The HTTP transport (WXClient._get) is stubbed, so these run without a panel.
Each test pins the EXACT decrypted wire payload a control op emits (the string
the panel would parse, minus the client's "&Sequence=" suffix) and the True/raise
behaviour of the reply handling. Fixtures are obviously fake (operator /
example-password) — no real credentials, hosts, names or PII.
"""
import datetime

import pytest

pytest.importorskip("cryptography")

from wxweb import control, crypto
from wxweb.client import WXClient, WXError

TEST_KEY = "0123456789ABCDEF"
_SEQ = "&Sequence="


class _StubClient(WXClient):
    """WXClient that records outgoing GETs and returns canned replies."""

    def __init__(self, replies):
        super().__init__("panel", "operator", "example-password")
        self.sent = []
        self._replies = replies
        self.sessid = "S" * 32
        self.wxkey = TEST_KEY

    def _get(self, query):
        self.sent.append(query)
        return self._replies.pop(0)


def _encrypt_reply(plaintext, key=TEST_KEY):
    """Build a wire response the client will decrypt (no SESSID prefix)."""
    return crypto.encrypt_query(plaintext, key, "")


def _ok(n=1):
    """A stub primed with `n` encrypted 'OK' replies."""
    return _StubClient([_encrypt_reply("OK") for _ in range(n)])


def _decrypt_sent(client, i):
    q = client.sent[i]
    body = q[len(client.sessid):] if q.startswith(client.sessid) else q
    return crypto.decrypt_response(body, client.wxkey)


def _payload(client, i):
    """Decrypted outgoing payload with the client's '&Sequence=' suffix removed."""
    pt = _decrypt_sent(client, i)
    assert pt.endswith(_SEQ), f"missing Sequence suffix: {pt!r}"
    return pt[: -len(_SEQ)]


# ─── the documented golden case ───

def test_generic_control_arm_area_away_exact_wire():
    c = _ok()
    assert control.control(c, "GXT_AREAS_TBL", 3, 3) is True
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_AREAS_TBL&RecId=3&Command=3"


def test_arm_area_away_matches_generic():
    c = _ok()
    assert control.arm_area(c, 3, "away") is True
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_AREAS_TBL&RecId=3&Command=3"


# ─── areas ───

@pytest.mark.parametrize("mode,code", [
    ("away", 3), ("home", 10), ("stay", 10), ("night", 5),
    ("instant", 5), ("force", 4), ("force_instant", 6), ("disarm", 0),
])
def test_arm_modes_map_to_codes(mode, code):
    c = _ok()
    control.arm_area(c, 7, mode)
    assert _payload(c, 0) == f"Command&Type=Control&SubType=GXT_AREAS_TBL&RecId=7&Command={code}"


def test_arm_mode_is_case_insensitive():
    c = _ok()
    control.arm_area(c, 1, "Away")
    assert _payload(c, 0).endswith("&Command=3")


def test_arm_area_unknown_mode_raises():
    c = _ok()
    with pytest.raises(WXError):
        control.arm_area(c, 1, "nope")
    assert c.sent == []  # nothing was sent


def test_disarm_area():
    c = _ok()
    control.disarm_area(c, 3)
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_AREAS_TBL&RecId=3&Command=0"


def test_silence_area():
    c = _ok()
    control.silence_area(c, 2)
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_AREAS_TBL&RecId=2&Command=9"


def test_walk_test_enable_disable():
    c = _ok(2)
    control.walk_test_enable(c, 4)
    control.walk_test_disable(c, 4)
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_AREAS_TBL&RecId=4&Command=7"
    assert _payload(c, 1) == "Command&Type=Control&SubType=GXT_AREAS_TBL&RecId=4&Command=8"


# ─── doors ───

def test_lock_unlock_door():
    c = _ok(2)
    control.lock_door(c, 1)
    control.unlock_door(c, 1)
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_DOORS_TBL&RecId=1&Command=0"
    assert _payload(c, 1) == "Command&Type=Control&SubType=GXT_DOORS_TBL&RecId=1&Command=1"


# ─── inputs ───

def test_bypass_input_until_disarm_and_permanent():
    c = _ok(2)
    control.bypass_input(c, 8)
    control.bypass_input(c, 8, permanent=True)
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_INPUTS_TBL&RecId=8&Command=1"
    assert _payload(c, 1) == "Command&Type=Control&SubType=GXT_INPUTS_TBL&RecId=8&Command=2"


def test_unbypass_input():
    c = _ok()
    control.unbypass_input(c, 8)
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_INPUTS_TBL&RecId=8&Command=0"


# ─── outputs / PGMs ───

def test_output_on_off():
    c = _ok(2)
    control.output_on(c, 5)
    control.output_off(c, 5)
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_PGMS_TBL&RecId=5&Command=1"
    assert _payload(c, 1) == "Command&Type=Control&SubType=GXT_PGMS_TBL&RecId=5&Command=0"


def test_output_on_timed_appends_data1_seconds():
    c = _ok()
    control.output_on_timed(c, 5, 30)
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_PGMS_TBL&RecId=5&Command=2&Data1=30"


def test_output_on_timed_clamps_to_uint16():
    c = _ok()
    control.output_on_timed(c, 5, 100000)
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_PGMS_TBL&RecId=5&Command=2&Data1=65535"


# ─── programmable functions & services ───

def test_pf_start_stop():
    c = _ok(2)
    control.pf_start(c, 2)
    control.pf_stop(c, 2)
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_PROGRAMMABLEFUNCTIONS_TBL&RecId=2&Command=1"
    assert _payload(c, 1) == "Command&Type=Control&SubType=GXT_PROGRAMMABLEFUNCTIONS_TBL&RecId=2&Command=0"


def test_service_start_stop():
    c = _ok(2)
    control.service_start(c, 6)
    control.service_stop(c, 6)
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_SERVICES_TBL&RecId=6&Command=1"
    assert _payload(c, 1) == "Command&Type=Control&SubType=GXT_SERVICES_TBL&RecId=6&Command=0"


# ─── SALTO doors ───

def test_salto_verbs():
    c = _ok(4)
    control.salto_open(c, 3)
    control.salto_emergency_open(c, 3)
    control.salto_emergency_close(c, 3)
    control.salto_cancel_emergency(c, 3)
    base = "Command&Type=Control&SubType=GXT_SALTODOORS_TBL&RecId=3&Command="
    assert _payload(c, 0) == base + "0"
    assert _payload(c, 1) == base + "1"
    assert _payload(c, 2) == base + "2"
    assert _payload(c, 3) == base + "3"


# ─── floors / elevators: Data1 = floor, Data2 = seconds ───

def test_floor_lock_and_unlock_split_recid_and_data1():
    c = _ok(2)
    control.floor_lock(c, 1, 4)
    control.floor_unlock(c, 1, 4)
    assert _payload(c, 0) == "Command&Type=Control&SubType=GXT_FLOORS_TBL&RecId=1&Command=0&Data1=4"
    assert _payload(c, 1) == "Command&Type=Control&SubType=GXT_FLOORS_TBL&RecId=1&Command=2&Data1=4"


def test_floor_unlock_timed_adds_data2_seconds():
    c = _ok()
    control.floor_unlock_timed(c, 1, 4, 30)
    assert _payload(c, 0) == (
        "Command&Type=Control&SubType=GXT_FLOORS_TBL&RecId=1&Command=1&Data1=4&Data2=30"
    )


def test_floor_unlock_timed_clamps_seconds():
    c = _ok()
    control.floor_unlock_timed(c, 2, 9, 99999)
    assert _payload(c, 0).endswith("&Command=1&Data1=9&Data2=65535")


# ─── pseudo-tables ───

def test_reset_antipassback():
    c = _ok()
    control.reset_antipassback(c, 42)
    assert _payload(c, 0) == "Command&Type=Control&SubType=RESET_ANTIPASSBACK&RecId=42&Command=0"


def test_set_clock_from_datetime_has_no_recid_or_command():
    c = _ok()
    control.set_clock(c, datetime.datetime(2026, 7, 17, 12, 5, 9))
    assert _payload(c, 0) == "Command&Type=Control&SubType=RTC&Data1=2026-07-17T12:05:09"


def test_set_clock_accepts_preformatted_string():
    c = _ok()
    control.set_clock(c, "2026-01-02T03:04:05")
    assert _payload(c, 0) == "Command&Type=Control&SubType=RTC&Data1=2026-01-02T03:04:05"


# ─── timed-seconds helper ───

@pytest.mark.parametrize("h,m,s,expected", [
    (0, 0, 0, 0),
    (0, 0, 30, 30),
    (0, 1, 0, 60),
    (1, 2, 3, 3723),
    (0, 0, 65535, 65535),
    (0, 0, 65536, 65535),   # cap
    (100, 0, 0, 65535),     # cap
])
def test_timed_seconds(h, m, s, expected):
    assert control.timed_seconds(h, m, s) == expected


# ─── reply handling: True on OK, raise otherwise ───

def test_control_returns_true_on_ok():
    c = _ok()
    assert control.control(c, "GXT_DOORS_TBL", 1, 1) is True


@pytest.mark.parametrize("reply", ["<no response>", "Request Failed", "denied"])
def test_control_raises_on_non_ok_encrypted_reply(reply):
    c = _StubClient([_encrypt_reply(reply)])
    with pytest.raises(WXError) as ei:
        control.control(c, "GXT_DOORS_TBL", 1, 1)
    assert reply in str(ei.value)   # the raw reply is surfaced


def test_control_raises_on_bare_fail():
    # client.query short-circuits a literal "FAIL" without decrypting.
    c = _StubClient(["FAIL"])
    with pytest.raises(WXError):
        control.control(c, "GXT_DOORS_TBL", 1, 1)


def test_control_raises_on_empty_reply():
    c = _StubClient([""])
    with pytest.raises(WXError):
        control.control(c, "GXT_DOORS_TBL", 1, 1)


# ─── metadata the CLI consumes ───

def test_destructive_covers_every_op_helper():
    # Every public op function is flagged destructive; pure helpers are not.
    ops = {
        "control", "arm_area", "disarm_area", "silence_area",
        "walk_test_enable", "walk_test_disable", "lock_door", "unlock_door",
        "bypass_input", "unbypass_input", "output_on", "output_off",
        "output_on_timed", "pf_start", "pf_stop", "service_start",
        "service_stop", "salto_open", "salto_emergency_open",
        "salto_emergency_close", "salto_cancel_emergency", "floor_lock",
        "floor_unlock", "floor_unlock_timed", "reset_antipassback", "set_clock",
    }
    assert ops == set(control.DESTRUCTIVE)
    for name in ops:
        assert callable(getattr(control, name))
    for pure in ("resolve_name", "timed_seconds"):
        assert pure not in control.DESTRUCTIVE


def test_commands_registry_matches_named_helpers():
    assert control.COMMANDS[control.AREAS]["arm"] == 3
    assert control.COMMANDS[control.AREAS]["arm_stay"] == 10
    assert control.COMMANDS[control.DOORS]["deny_entry_exit"] == 9
    assert control.COMMANDS[control.INPUTS]["bypass_permanent"] == 2
    assert control.COMMANDS[control.OUTPUTS]["on_timed"] == 2
    # floors: unlock (2) and unlock_timed (1) are deliberately not sequential
    assert control.COMMANDS[control.FLOORS]["unlock"] == 2
    assert control.COMMANDS[control.FLOORS]["unlock_timed"] == 1


def test_arm_modes_are_the_documented_set():
    assert control.ARM_MODES == {
        "away": 3, "home": 10, "stay": 10, "night": 5,
        "instant": 5, "force": 4, "force_instant": 6, "disarm": 0,
    }


# ─── resolve_name ───

def test_resolve_name_maps_recid_via_list():
    # List reply: RecId=Name pairs (obviously fake names).
    c = _StubClient([_encrypt_reply("1=Front&3=Garage")])
    assert control.resolve_name(c, "GXT_AREAS_TBL", 3) == "Garage"
    assert "Request&Type=List&SubType=GXT_AREAS_TBL" in _decrypt_sent(c, 0)


def test_resolve_name_returns_none_when_absent():
    c = _StubClient([_encrypt_reply("1=Front&3=Garage")])
    assert control.resolve_name(c, "GXT_AREAS_TBL", 9) is None
