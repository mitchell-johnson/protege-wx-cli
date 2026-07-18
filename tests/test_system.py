"""Offline tests for wxweb.system — session/health/events/operator wiring.

The HTTP transport (WXClient._get) is stubbed, so these run without a panel.
They pin the exact request payloads the module emits and the parsing of replies.
All fixtures are obviously fake (operator / example-password); no real
credentials, names, or PII appear anywhere.
"""
import pytest

pytest.importorskip("cryptography")

from wxweb import crypto, system
from wxweb.client import WXClient, WXError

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


def _decrypt_sent(c, i):
    """Decrypt the i-th query the client sent (includes the &Sequence= suffix)."""
    q = c.sent[i]
    body = q[len(c.sessid):] if q.startswith(c.sessid) else q
    return crypto.decrypt_response(body, c.wxkey)


def _assert_sent(c, i, payload):
    """Pin the exact wire payload: what the module built + client's &Sequence=."""
    assert _decrypt_sent(c, i) == payload + "&Sequence="


# ─── session / system / health ───

def test_server_time_parses_epoch():
    # ServerTime is sent UNENCRYPTED (query_plain): the reply is plaintext and
    # the sent payload has no &Sequence= suffix and is not encrypted.
    c = _Stub(["ts=1700000000"])
    assert system.server_time(c) == 1700000000
    assert c.sent[0] == "Command&Type=Session&SubType=ServerTime"


def test_server_time_rejects_non_numeric():
    c = _Stub(["ts=notanumber"])
    with pytest.raises(WXError):
        system.server_time(c)


def test_server_time_rejects_missing_ts():
    c = _Stub(["<no response>"])
    with pytest.raises(WXError):
        system.server_time(c)


def test_heartbeat_true_when_alive():
    c = _Stub([_reply("OK")])
    assert system.heartbeat(c) is True
    _assert_sent(c, 0, "Command&Type=Session&SubType=Heartbeat")


def test_heartbeat_empty_reply_is_still_alive():
    c = _Stub([_reply("")])
    assert system.heartbeat(c) is True


def test_health_values_parses_kv():
    c = _Stub([_reply("SerialNumber=1234567&HardwareType=PRT-WX&FirmwareVersion=4.00.1234")])
    vals = system.health_values(c)
    assert vals["SerialNumber"] == "1234567"
    assert vals["FirmwareVersion"] == "4.00.1234"
    _assert_sent(c, 0, "Request&Type=Health&SubType=Values")


def test_health_troubles_empty_when_no_response():
    c = _Stub([_reply("<no response>")])
    assert system.health_troubles(c) == []
    _assert_sent(c, 0, "Request&Type=Health&SubType=List")


def test_health_troubles_splits_list():
    c = _Stub([_reply("Mains Fail&Battery Low")])
    assert system.health_troubles(c) == ["Mains Fail", "Battery Low"]


def test_health_troubles_ignores_trailing_separator():
    c = _Stub([_reply("Mains Fail&")])
    assert system.health_troubles(c) == ["Mains Fail"]


def test_licence_limits_parses_kv():
    c = _Stub([_reply("MaxUsers=1000&MaxDoors=2&MaxAreas=8")])
    limits = system.licence_limits(c)
    assert limits == {"MaxUsers": "1000", "MaxDoors": "2", "MaxAreas": "8"}
    _assert_sent(c, 0, "Request&Type=System&SubType=LicenceLimits")


def test_site_name_extracts_value():
    c = _Stub([_reply("SiteName=Test Bench")])
    assert system.site_name(c) == "Test Bench"
    _assert_sent(c, 0, "Command&Type=Session&SubType=SiteName")


def test_site_name_missing_is_empty_string():
    c = _Stub([_reply("<no response>")])
    assert system.site_name(c) == ""


# ─── events ───

def test_events_latest_update_previous_payloads():
    c = _Stub([_reply("evt1"), _reply("evt2"), _reply("evt3")])
    assert system.events_latest(c) == "evt1"
    assert system.events_update(c) == "evt2"
    assert system.events_previous(c) == "evt3"
    _assert_sent(c, 0, "Request&Type=Events&SubType=Latest")
    _assert_sent(c, 1, "Request&Type=Events&SubType=Update")
    _assert_sent(c, 2, "Request&Type=Events&SubType=Previous")


def test_export_events_csv_payload_and_passthrough():
    c = _Stub([_reply("time,event\n2024-01-01T00:00:00,Armed")])
    out = system.export_events_csv(c, "2024-01-01T00:00:00", "2024-01-31T23:59:59")
    assert out.startswith("time,event")
    _assert_sent(
        c, 0,
        "Request&Type=Events&SubType=ExportCSV"
        "&StartDate=2024-01-01T00:00:00&EndDate=2024-01-31T23:59:59",
    )


# ─── modules ───

def test_module_list_payloads():
    c = _Stub([_reply("mod-data"), _reply("mod-typed")])
    assert system.module_list(c) == "mod-data"
    assert system.module_list_typed(c) == "mod-typed"
    _assert_sent(c, 0, "Request&Type=Modules&SubType=List")
    _assert_sent(c, 1, "Request&Type=Modules&SubType=ListWithSubType")


# ─── operators ───

def test_list_operators_empty_search():
    c = _Stub([_reply("1=operator&2=installer")])
    assert system.list_operators(c) == {"1": "operator", "2": "installer"}
    _assert_sent(c, 0, "Command&Type=Session&SubType=ListOperators&str=")


def test_list_operators_encodes_search():
    c = _Stub([_reply("1=operator")])
    system.list_operators(c, "front desk")
    _assert_sent(c, 0, "Command&Type=Session&SubType=ListOperators&str=front%20desk")


def test_list_operators_no_records():
    c = _Stub([_reply("<no response>")])
    assert system.list_operators(c) == {}


def test_get_operator_parses_fields():
    c = _Stub([_reply("OperatorId=5&Name=operator&UserName=operator&Role=2")])
    rec = system.get_operator(c, 5)
    assert rec["Role"] == "2"
    _assert_sent(c, 0, "Command&Type=Session&SubType=GetOperator&OperatorId=5")


def test_get_operator_missing_raises():
    c = _Stub([_reply("<no response>")])
    with pytest.raises(WXError):
        system.get_operator(c, 999)


def test_resolve_operator_prefers_name():
    c = _Stub([_reply("OperatorId=5&Name=Front Desk&UserName=front")])
    assert system.resolve_operator(c, 5) == "Front Desk"


def test_resolve_operator_falls_back_on_error():
    c = _Stub([_reply("<no response>")])
    assert system.resolve_operator(c, 5) == "OperatorId=5"


def test_hash_operator_password_matches_crypto():
    h = system.hash_operator_password("example-password")
    assert h == crypto.sha1_hex("example-password")
    assert len(h) == 40 and system._is_sha1_hex(h)


def test_save_operator_update_pins_full_payload():
    pw = crypto.sha1_hex("example-password")
    c = _Stub([_reply("OK")])
    ok = system.save_operator(
        c,
        operator_id=5,
        action="update",
        name="operator",
        username="operator",
        password_sha1=pw,
        role=2,
        timeout=300,
        language="en",
        timeout_enabled=True,
    )
    assert ok is True
    _assert_sent(
        c, 0,
        "Command&Type=Session&SubType=SaveOperator"
        "&OperatorId=5&action=update"
        "&Name=operator&UserName=operator"
        "&Timeout=300"
        f"&Password={pw}"
        "&Language=en&Role=2&TimeoutEnabled=true",
    )


def test_save_operator_insert_has_empty_id_and_insert_action():
    pw = crypto.sha1_hex("example-password")
    c = _Stub([_reply("OK")])
    system.save_operator(
        c,
        operator_id="",
        action="insert",
        name="operator",
        username="operator",
        password_sha1=pw,
        role=1,
    )
    sent = _decrypt_sent(c, 0)
    assert "&OperatorId=&action=insert" in sent
    assert "&TimeoutEnabled=false" in sent  # default


def test_save_operator_keep_password_sentinel():
    c = _Stub([_reply("OK")])
    system.save_operator(
        c,
        operator_id=5,
        name="operator",
        username="operator",
        password_sha1=system.KEEP_PASSWORD,
        role=2,
    )
    assert "&Password=********&" in _decrypt_sent(c, 0)


def test_save_operator_rejects_plaintext_password_without_sending():
    c = _Stub([])  # no replies: a network call would IndexError
    with pytest.raises(ValueError):
        system.save_operator(
            c,
            name="operator",
            username="operator",
            password_sha1="hunter2",  # not a 40-char hex digest
            role=2,
        )
    assert c.sent == []  # nothing hit the wire


def test_save_operator_rejects_bad_action():
    c = _Stub([])
    with pytest.raises(ValueError):
        system.save_operator(
            c,
            name="operator",
            username="operator",
            password_sha1=system.KEEP_PASSWORD,
            role=2,
            action="delete",
        )
    assert c.sent == []


def test_save_operator_non_ok_raises():
    c = _Stub([_reply("FAIL")])
    with pytest.raises(WXError):
        system.save_operator(
            c,
            operator_id=5,
            name="operator",
            username="operator",
            password_sha1=system.KEEP_PASSWORD,
            role=2,
        )


def test_delete_operator_payload_and_ok():
    c = _Stub([_reply("OK")])
    assert system.delete_operator(c, 5) is True
    _assert_sent(c, 0, "Command&Type=Session&SubType=DeleteOperator&OperatorId=5")


def test_delete_operator_denied_raises():
    c = _Stub([_reply("Request Failed")])
    with pytest.raises(WXError):
        system.delete_operator(c, 5)


# ─── roles ───

def test_get_role_payload():
    c = _Stub([_reply("RoleId=2&Name=Installer&PageArea=1")])
    rec = system.get_role(c, 2)
    assert rec["Name"] == "Installer"
    _assert_sent(c, 0, "Command&Type=Session&SubType=GetRole&RoleId=2")


def test_get_role_missing_raises():
    c = _Stub([_reply("<no response>")])
    with pytest.raises(WXError):
        system.get_role(c, 999)


def test_save_role_serializes_flags():
    c = _Stub([_reply("OK")])
    assert system.save_role(c, 2, {"PageArea": "1", "PageDoor": "0"}) is True
    _assert_sent(
        c, 0,
        "Command&Type=Session&SubType=SaveRole&RoleId=2&PageArea=1&PageDoor=0",
    )


def test_save_role_no_flags():
    c = _Stub([_reply("OK")])
    system.save_role(c, 2, {})
    _assert_sent(c, 0, "Command&Type=Session&SubType=SaveRole&RoleId=2")


# ─── metadata ───

def test_destructive_set_is_exactly_the_writes():
    assert system.DESTRUCTIVE == {"save_operator", "delete_operator", "save_role"}
