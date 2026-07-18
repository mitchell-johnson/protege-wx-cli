"""Offline tests for the WX client's record layer and request wiring.

The HTTP transport (WXClient._get) is stubbed, so these run without a panel.
They pin the request payloads the client emits and the parsing of replies.
"""
import pytest

pytest.importorskip("cryptography")

from wxweb import crypto
from wxweb.client import WXClient, parse_kv

TEST_KEY = "0123456789ABCDEF"


def test_parse_kv_basic():
    assert parse_kv("KeypadId=1&Name=Front Door&DefaultDisplayLineOne=Hi") == {
        "KeypadId": "1", "Name": "Front Door", "DefaultDisplayLineOne": "Hi",
    }


def test_parse_kv_keeps_value_after_first_equals():
    assert parse_kv("a=b=c&d=e")["a"] == "b=c"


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


def test_query_wraps_payload_and_decrypts():
    c = _StubClient([_encrypt_reply("KeypadId=1&Name=Hall")])
    out = c.query("Request&Type=Detail&SubType=GXT_KEYPADS_TBL&RecId=1")
    assert out == "KeypadId=1&Name=Hall"
    assert c.sent[0].startswith("S" * 32)


def test_list_records_parses_pairs():
    c = _StubClient([_encrypt_reply("1=Home Alarm&2=Garage")])
    assert c.list_records("GXT_AREAS_TBL") == {"1": "Home Alarm", "2": "Garage"}
    assert "Request&Type=List&SubType=GXT_AREAS_TBL" in _decrypt_sent(c, 0)


def test_get_record_uses_detail():
    c = _StubClient([_encrypt_reply("InputId=1&Name=Zone1&Area1=16")])
    rec = c.get_record("GXT_INPUTS_TBL", 1)
    assert rec["Area1"] == "16"
    assert "Request&Type=Detail&SubType=GXT_INPUTS_TBL&RecId=1" in _decrypt_sent(c, 0)


def test_update_fields_reads_then_submits_all():
    c = _StubClient([
        _encrypt_reply("InputId=1&Name=Zone1&Area1=0&Area2=0"),
        _encrypt_reply("OK"),
    ])
    resp = c.update_fields("GXT_INPUTS_TBL", 1, {"Area1": "16"})
    assert resp == "OK"
    submit = _decrypt_sent(c, 1)
    assert submit.startswith("Command&Type=Submit&SubType=GXT_INPUTS_TBL")
    assert "Area1=16" in submit
    assert "Name=Zone1" in submit
    assert "action=update" in submit and "RecId=1" in submit


def test_update_fields_raises_on_non_ok():
    c = _StubClient([
        _encrypt_reply("InputId=1&Name=Zone1"),
        _encrypt_reply("ERROR: locked"),
    ])
    with pytest.raises(Exception):
        c.update_fields("GXT_INPUTS_TBL", 1, {"Name": "Zone1b"})


def test_delete_record_sends_delete_and_requires_ok():
    c = _StubClient([_encrypt_reply("OK")])
    assert c.delete_record("GXT_KEYPADS_TBL", 3) == "OK"
    assert _decrypt_sent(c, 0) == "Command&Type=Delete&SubType=GXT_KEYPADS_TBL&RecId=3&Sequence="


def test_delete_record_raises_on_non_ok():
    c = _StubClient([_encrypt_reply("FAIL")])
    with pytest.raises(Exception):
        c.delete_record("GXT_KEYPADS_TBL", 3)


def test_create_record_uses_insert_action_and_empty_recid():
    c = _StubClient([_encrypt_reply("OK")])
    c.create_record("GXT_AREAS_TBL", {"Name": "New Area"})
    submit = _decrypt_sent(c, 0)
    assert submit.startswith("Command&Type=Submit&SubType=GXT_AREAS_TBL")
    assert "action=insert" in submit and "RecId=" in submit


def _decrypt_sent(client, i):
    q = client.sent[i]
    body = q[len(client.sessid):] if q.startswith(client.sessid) else q
    return crypto.decrypt_response(body, client.wxkey)
