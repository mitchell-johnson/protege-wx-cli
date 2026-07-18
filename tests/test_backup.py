"""Offline tests for wxweb.backup — config dump, diff, and selective restore.

Uses an in-memory fake panel (overriding the record CRUD methods) so the
backup/restore logic is tested without any network or crypto.
"""
import pytest

pytest.importorskip("cryptography")

from wxweb import backup
from wxweb.client import WXClient, WXError


class _FakePanel(WXClient):
    def __init__(self, records):
        super().__init__("panel", "operator", "example-password")
        self.sessid = "S" * 32
        self.wxkey = "0123456789ABCDEF"
        # {table: {recid(str): {field: value}}}
        self._records = {t: {str(k): dict(v) for k, v in recs.items()}
                         for t, recs in records.items()}
        self.submitted = []

    def list_records(self, table, search=""):
        return {rid: rec.get("Name", "") for rid, rec in self._records.get(table, {}).items()}

    def get_record(self, table, recid):
        recs = self._records.get(table, {})
        if str(recid) not in recs:
            raise WXError(f"no record {recid} in {table}")
        return dict(recs[str(recid)])

    def submit_record(self, table, recid, fields, *, action="update"):
        self.submitted.append((table, str(recid), dict(fields), action))
        self._records.setdefault(table, {})[str(recid)] = dict(fields)
        return "OK"


def test_backup_reads_all_records_of_a_table():
    panel = _FakePanel({"GXT_KEYPADS_TBL": {
        1: {"Name": "Front", "DefaultDisplayLineOne": "Hi"},
        2: {"Name": "Back", "DefaultDisplayLineOne": "Yo"},
    }})
    data = backup.backup_config(panel, tables=["GXT_KEYPADS_TBL"])
    assert data["GXT_KEYPADS_TBL"]["1"]["Name"] == "Front"
    assert set(data["GXT_KEYPADS_TBL"]) == {"1", "2"}


def test_backup_singleton_uses_recid_zero():
    panel = _FakePanel({"GXT_CONTROLLERS_TBL": {0: {"Name": "Ctrl", "TimeZone": "12"}}})
    data = backup.backup_config(panel, tables=["GXT_CONTROLLERS_TBL"])
    assert data["GXT_CONTROLLERS_TBL"]["0"]["TimeZone"] == "12"


def test_backup_skips_session_verb_tables():
    panel = _FakePanel({"GXT_OPERATORS_TBL": {21: {"Name": "Test Op"}}})
    # operators use Session verbs, not record CRUD — excluded from backup
    assert backup.backup_config(panel, tables=["GXT_OPERATORS_TBL"]) == {}


def test_diff_record_ignores_readonly_and_finds_changes():
    current = {"Name": "A", "ExitTimeSeconds": "45", "LastModified": "yesterday"}
    desired = {"Name": "A", "ExitTimeSeconds": "60", "LastModified": "today"}
    assert backup.diff_record(current, desired) == {"ExitTimeSeconds": "60"}


def test_restore_only_writes_differing_records():
    panel = _FakePanel({"GXT_AREAS_TBL": {
        16: {"Name": "Area 1", "ExitTimeSeconds": "45"},
        17: {"Name": "Area 2", "ExitTimeSeconds": "30"},
    }})
    data = {"GXT_AREAS_TBL": {
        "16": {"Name": "Area 1", "ExitTimeSeconds": "60"},   # changed
        "17": {"Name": "Area 2", "ExitTimeSeconds": "30"},   # identical
    }}
    results = backup.restore_config(panel, data)
    by_id = {r["recid"]: r["status"] for r in results}
    assert by_id == {"16": "updated", "17": "unchanged"}
    # only the changed record was submitted
    assert [s[1] for s in panel.submitted] == ["16"]


def test_restore_dry_run_writes_nothing():
    panel = _FakePanel({"GXT_AREAS_TBL": {16: {"Name": "A", "ExitTimeSeconds": "45"}}})
    data = {"GXT_AREAS_TBL": {"16": {"Name": "A", "ExitTimeSeconds": "60"}}}
    results = backup.restore_config(panel, data, dry_run=True)
    assert results[0]["status"] == "would-update"
    assert panel.submitted == []


def test_restore_strips_readonly_fields_from_write():
    panel = _FakePanel({"GXT_AREAS_TBL": {16: {"Name": "A", "ExitTimeSeconds": "45"}}})
    data = {"GXT_AREAS_TBL": {"16": {"Name": "A", "ExitTimeSeconds": "60",
                                     "LastModified": "x", "Created": "y"}}}
    backup.restore_config(panel, data)
    submitted_fields = panel.submitted[0][2]
    assert "LastModified" not in submitted_fields and "Created" not in submitted_fields
    assert submitted_fields["ExitTimeSeconds"] == "60"


def test_restore_force_rewrites_even_identical():
    panel = _FakePanel({"GXT_AREAS_TBL": {16: {"Name": "A", "ExitTimeSeconds": "45"}}})
    data = {"GXT_AREAS_TBL": {"16": {"Name": "A", "ExitTimeSeconds": "45"}}}
    results = backup.restore_config(panel, data, force=True)
    assert results[0]["status"] == "updated"
    assert len(panel.submitted) == 1


def test_restore_ignores_meta_key():
    panel = _FakePanel({"GXT_AREAS_TBL": {16: {"Name": "A"}}})
    data = {"_meta": {"tool": "x"}, "GXT_AREAS_TBL": {"16": {"Name": "A"}}}
    results = backup.restore_config(panel, data)
    assert all(r["table"] != "_meta" for r in results)


def test_summarize_counts_tables_and_records():
    data = {"_meta": {}, "GXT_AREAS_TBL": {"16": {}}, "GXT_KEYPADS_TBL": {"1": {}, "2": {}}}
    assert backup.summarize(data) == (2, 3)
