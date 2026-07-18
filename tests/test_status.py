"""Offline tests for the read-only status layer (wxweb/status.py).

The HTTP transport (WXClient._get) is stubbed, so these run without a panel.
They pin the exact request payload emitted per status type and assert the
decoding of canned encrypted replies. Fixtures are obviously fake.
"""
import pytest

pytest.importorskip("cryptography")

from wxweb import crypto, status
from wxweb.client import WXClient

TEST_KEY = "0123456789ABCDEF"


class _Stub(WXClient):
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


def _reply(plaintext, key=TEST_KEY):
    """Build a wire response the client will decrypt (no SESSID prefix)."""
    return crypto.encrypt_query(plaintext, key, "")


def _decrypt_sent(client, i):
    q = client.sent[i]
    body = q[len(client.sessid):] if q.startswith(client.sessid) else q
    return crypto.decrypt_response(body, client.wxkey)


def _one(replies, type):
    """Run status() once against a stub and return (records, stub)."""
    c = _Stub(replies)
    return status.status(c, type), c


# ─────────────────────────── request wiring ───────────────────────────

HELPERS_AND_SUBTYPES = [
    (status.status_areas, "GXT_AREAS_TBL"),
    (status.status_doors, "GXT_DOORS_TBL"),
    (status.status_inputs, "GXT_INPUTS_TBL"),
    (status.status_troubleinputs, "GXT_TROUBLEINPUTS_TBL"),
    (status.status_outputs, "GXT_PGMS_TBL"),
    (status.status_services, "GXT_SERVICES_TBL"),
    (status.status_schedules, "GXT_SCHEDULES_TBL"),
    (status.status_programmablefunctions, "GXT_PROGRAMMABLEFUNCTIONS_TBL"),
    (status.status_floors, "GXT_FLOORS_TBL"),
]


@pytest.mark.parametrize("helper, subtype", HELPERS_AND_SUBTYPES)
def test_helper_pins_exact_request_payload(helper, subtype):
    c = _Stub([_reply("")])
    helper(c)
    assert _decrypt_sent(c, 0) == f"Request&Type=Status&SubType={subtype}&Sequence="


def test_subtypes_map_is_complete():
    assert status.SUBTYPES == {
        "areas": "GXT_AREAS_TBL",
        "doors": "GXT_DOORS_TBL",
        "inputs": "GXT_INPUTS_TBL",
        "troubleinputs": "GXT_TROUBLEINPUTS_TBL",
        "outputs": "GXT_PGMS_TBL",
        "services": "GXT_SERVICES_TBL",
        "schedules": "GXT_SCHEDULES_TBL",
        "programmablefunctions": "GXT_PROGRAMMABLEFUNCTIONS_TBL",
        "floors": "GXT_FLOORS_TBL",
    }


def test_status_is_read_only():
    assert status.DESTRUCTIVE == frozenset()


# ─────────────────────────── area decode ───────────────────────────

def test_area_armed_with_siren_notify():
    # status1=0 (24hr Disabled), status2=128 (Armed), notify=2 (bit1 = siren).
    recs, _ = _one([_reply("Area1=0,128,2")], "areas")
    assert len(recs) == 1
    a = recs[0]
    assert a["recid"] == 1
    assert (a["status1_code"], a["status1"]) == (0, "24hr Disabled")
    assert (a["status2_code"], a["status2"]) == (128, "Armed")
    assert a["notify_code"] == 2
    assert "SirenActivated" in a["notify"]
    assert a["notify_primary"] == "SirenActivated"


def test_area_notify_bitfield_multi_flags():
    # notify=5 -> bit0 (AlarmActivated) + bit2 (AlarmsInMemory).
    recs, _ = _one([_reply("Area3=128,129,5")], "areas")
    a = recs[0]
    assert a["status1"] == "24hr Enabled"      # 128
    assert a["status2"] == "ExitDelay"         # 129
    assert a["notify"] == ["AlarmActivated", "AlarmsInMemory"]
    assert a["notify_primary"] == "AlarmActivated"


def test_area_notify_priority_orders_siren_first():
    # notify=3 -> bit0 (Alarm) + bit1 (Siren); UI priority puts siren first.
    recs, _ = _one([_reply("Area1=0,128,3")], "areas")
    a = recs[0]
    assert a["notify"] == ["SirenActivated", "AlarmActivated"]
    assert a["notify_primary"] == "SirenActivated"


def test_area_disarmed_has_no_notify_flags():
    recs, _ = _one([_reply("Area1=0,0,0")], "areas")
    a = recs[0]
    assert a["status2"] == "Disarmed"
    assert a["notify"] == []
    assert a["notify_primary"] is None


def test_sentinel_recid_is_skipped():
    recs, _ = _one([_reply("Area1=0,128,0&Area2147483647=0,0,0")], "areas")
    assert [r["recid"] for r in recs] == [1]


# ─────────────────────────── door decode ───────────────────────────

def test_door_lock_and_position():
    recs, _ = _one([_reply("Door1=1,3")], "doors")
    d = recs[0]
    assert (d["lock_code"], d["lock"]) == (1, "UnlockedByUser")
    assert (d["position_code"], d["position"]) == (3, "LeftOpen")


def test_door_unknown_code_is_labelled():
    recs, _ = _one([_reply("Door7=99,0")], "doors")
    d = recs[0]
    assert d["recid"] == 7
    assert d["lock"] == "Unknown(99)"
    assert d["position"] == "Closed"


# ─────────────────────────── input / trouble decode ───────────────────────────

def test_input_status_and_function_bits():
    # status=2 (Tamper), function=5 -> bit0 (Bypassed) + bit2 (SirenLockout).
    recs, _ = _one([_reply("Input1=2,5")], "inputs")
    i = recs[0]
    assert (i["status_code"], i["status"]) == (2, "Tamper")
    assert i["function_code"] == 5
    assert i["function"] == ["Bypassed", "SirenLockout"]


def test_input_no_function_bits():
    recs, _ = _one([_reply("Input4=1,0")], "inputs")
    assert recs[0]["status"] == "Open"
    assert recs[0]["function"] == []


def test_troubleinput_decode():
    recs, _ = _one([_reply("TroubleInput2=1,2")], "troubleinputs")
    t = recs[0]
    assert (t["status_code"], t["status"]) == (1, "Open")
    assert t["function"] == ["BypassLatched"]


# ─────────────────────────── simple single-code types ───────────────────────────

def test_output_decode():
    recs, _ = _one([_reply("Output1=3")], "outputs")
    assert (recs[0]["status_code"], recs[0]["status"]) == (3, "OnTimed")


def test_service_decode():
    recs, _ = _one([_reply("Service1=5")], "services")
    assert recs[0]["status"] == "OnHoldByService"


def test_schedule_active_period():
    recs, _ = _one([_reply("Schedule1=3&Schedule2=0")], "schedules")
    assert [r["status"] for r in recs] == ["Active 3", "Inactive"]


def test_programmablefunction_decode():
    recs, _ = _one([_reply("ProgrammableFunction1=2")], "programmablefunctions")
    assert recs[0]["status"] == "ProgramError"


# ─────────────────────────── floor / elevator decode ───────────────────────────

def test_floor_uses_elevator_key_and_csv_floor_id():
    # key FloorElevator{car}; csv = floorId,status.
    recs, _ = _one([_reply("FloorElevator2=5,2")], "floors")
    f = recs[0]
    assert f["recid"] == 2 and f["elevator"] == 2
    assert f["floor_id"] == 5
    assert (f["status_code"], f["status"]) == (2, "UnlockedArea")


def test_floor_multiple_rows_same_car():
    recs, _ = _one([_reply("FloorElevator1=1,0&FloorElevator1=2,3")], "floors")
    assert [(r["elevator"], r["floor_id"], r["status"]) for r in recs] == [
        (1, 1, "Locked"),
        (1, 2, "Unlocked"),
    ]


# ─────────────────────────── empty / error replies ───────────────────────────

def test_empty_raw_reply_returns_empty_list():
    recs, _ = _one([""], "areas")             # panel returned nothing
    assert recs == []


def test_decrypted_empty_reply_returns_empty_list():
    recs, _ = _one([_reply("")], "doors")
    assert recs == []


def test_no_response_text_returns_empty_list():
    recs, _ = _one([_reply("<no response>")], "inputs")
    assert recs == []


# ─────────────────────────── type resolution ───────────────────────────

@pytest.mark.parametrize("alias, subtype", [
    ("area", "GXT_AREAS_TBL"),
    ("AREAS", "GXT_AREAS_TBL"),
    ("pgm", "GXT_PGMS_TBL"),
    ("elevator", "GXT_FLOORS_TBL"),
    ("zone", "GXT_INPUTS_TBL"),
    ("GXT_DOORS_TBL", "GXT_DOORS_TBL"),
])
def test_type_aliases_resolve_to_subtype(alias, subtype):
    c = _Stub([_reply("")])
    status.status(c, alias)
    assert _decrypt_sent(c, 0) == f"Request&Type=Status&SubType={subtype}&Sequence="


def test_unknown_type_raises_valueerror():
    c = _Stub([_reply("")])
    with pytest.raises(ValueError):
        status.status(c, "widgets")
