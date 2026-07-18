"""Offline tests for the WX table catalog (pure data + name resolution).

No panel or network is involved; these pin the registry contents, the
special-case flags, and the alias/page/full-name resolution rules.
"""
import dataclasses
import re

import pytest

from wxweb import catalog
from wxweb.catalog import TABLES, SENTINELS, TableInfo, resolve_table, table_info

# recon/tables.md lists 41 unique GXT_*_TBL names: 36 with dedicated editors
# plus 5 FK-target (List/Detail-only) tables. (The doc's prose says "40" but
# enumerates 41; the catalog carries the full set.)
EXPECTED_TABLES = {
    "GXT_AREAS_TBL", "GXT_AREAGROUPS_TBL", "GXT_DOORS_TBL", "GXT_DOORGROUPS_TBL",
    "GXT_DOORTYPES_TBL", "GXT_INPUTS_TBL", "GXT_INPUTTYPES_TBL",
    "GXT_TROUBLEINPUTS_TBL", "GXT_PGMS_TBL", "GXT_PGMGROUPS_TBL",
    "GXT_KEYPADS_TBL", "GXT_KEYPADGROUPS_TBL", "GXT_MENUGROUPS_TBL",
    "GXT_USERS_TBL", "GXT_ACCESSLEVELS_TBL", "GXT_CREDENTIALTYPES_TBL",
    "GXT_SCHEDULES_TBL", "GXT_HOLIDAYGROUPS_TBL", "GXT_READERUNITS_TBL",
    "GXT_READEREXPANDERS_TBL", "GXT_INPUTEXPANDERS_TBL",
    "GXT_ANALOGEXPANDERS_TBL", "GXT_CAMERAS_TBL", "GXT_ELEVATORCARS_TBL",
    "GXT_FLOORS_TBL", "GXT_FLOORGROUPS_TBL", "GXT_ELEVATORGROUPS_TBL",
    "GXT_AUTOMATION_TBL", "GXT_PROGRAMMABLEFUNCTIONS_TBL", "GXT_SERVICES_TBL",
    "GXT_PHONENUMBERS_TBL", "GXT_EVENTREPORTS_TBL", "GXT_OPERATORS_TBL",
    "GXT_ROLES_TBL", "GXT_CONTROLLERS_TBL", "GXT_SITEDETAILS_TBL",
    "GXT_RECORDGROUPS_TBL", "GXT_DATAVALUES_TBL", "GXT_CONTROLLERSETTINGS_TBL",
    "GXT_OPERATORNAMES_TBL", "GXT_PGMEXPANDERS_TBL",
}


def test_all_41_tables_present():
    assert len(TABLES) == 41
    assert set(TABLES) == EXPECTED_TABLES


def test_key_matches_table_field():
    for name, info in TABLES.items():
        assert name == info.table


def test_every_tableinfo_well_formed():
    name_re = re.compile(r"GXT_[A-Z0-9]+_TBL")
    for info in TABLES.values():
        assert info.table and name_re.fullmatch(info.table), info.table
        assert info.table.isupper()
        assert info.page and info.page.strip() == info.page
        assert info.pk and info.pk.endswith("Id"), info.pk
        assert isinstance(info.note, str)


def test_tableinfo_is_frozen():
    info = TABLES["GXT_AREAS_TBL"]
    with pytest.raises(dataclasses.FrozenInstanceError):
        info.page = "hacked"  # type: ignore[misc]


def _flagged(attr):
    return {info.table for info in TABLES.values() if getattr(info, attr)}


def test_session_verbs_flag():
    assert _flagged("session_verbs") == {"GXT_OPERATORS_TBL", "GXT_ROLES_TBL"}


def test_needs_sequence_flag():
    assert _flagged("needs_sequence") == {
        "GXT_USERS_TBL", "GXT_ACCESSLEVELS_TBL", "GXT_EVENTREPORTS_TBL",
    }


def test_type_switched_flag():
    assert _flagged("type_switched") == {
        "GXT_SERVICES_TBL", "GXT_PROGRAMMABLEFUNCTIONS_TBL",
    }


def test_wxpert_gated_flag():
    assert _flagged("wxpert_gated") == {
        "GXT_FLOORS_TBL", "GXT_FLOORGROUPS_TBL", "GXT_ELEVATORCARS_TBL",
        "GXT_ELEVATORGROUPS_TBL", "GXT_PROGRAMMABLEFUNCTIONS_TBL",
    }


def test_singleton_flag():
    # controllers + sitedetails per the brief's explicit list, plus
    # controllersettings — the brief's singleton spec names it too
    # ("controllers/sitedetails/controllersettings RecId=0") and it is
    # addressed as RecId=0, so the CLI must treat it as a singleton.
    assert _flagged("singleton") == {
        "GXT_CONTROLLERS_TBL", "GXT_SITEDETAILS_TBL",
        "GXT_CONTROLLERSETTINGS_TBL",
    }


def test_form_id_notes_present():
    for name in ("GXT_PGMS_TBL", "GXT_PGMGROUPS_TBL", "GXT_READERUNITS_TBL",
                 "GXT_ELEVATORCARS_TBL"):
        assert "form id" in TABLES[name].note.lower()
    assert "ReportId" in TABLES["GXT_EVENTREPORTS_TBL"].note


@pytest.mark.parametrize("alias, expected", [
    # short aliases the team lead called out
    ("areas", "GXT_AREAS_TBL"),
    ("keypads", "GXT_KEYPADS_TBL"),
    ("inputs", "GXT_INPUTS_TBL"),
    ("outputs", "GXT_PGMS_TBL"),
    ("doors", "GXT_DOORS_TBL"),
    ("users", "GXT_USERS_TBL"),
    ("schedules", "GXT_SCHEDULES_TBL"),
    ("accesslevels", "GXT_ACCESSLEVELS_TBL"),
    ("inputtypes", "GXT_INPUTTYPES_TBL"),
    ("doortypes", "GXT_DOORTYPES_TBL"),
    # singular / synonym forms
    ("output", "GXT_PGMS_TBL"),
    ("pgm", "GXT_PGMS_TBL"),
    ("reader", "GXT_READERUNITS_TBL"),
    ("readerunits", "GXT_READERUNITS_TBL"),
    ("elevators", "GXT_ELEVATORCARS_TBL"),
    ("controllers", "GXT_CONTROLLERS_TBL"),
    ("licence", "GXT_SITEDETAILS_TBL"),
    ("sitedetails", "GXT_SITEDETAILS_TBL"),
    ("pf", "GXT_PROGRAMMABLEFUNCTIONS_TBL"),
    ("controllersettings", "GXT_CONTROLLERSETTINGS_TBL"),
])
def test_resolve_aliases(alias, expected):
    assert resolve_table(alias) == expected


@pytest.mark.parametrize("value, expected", [
    ("GXT_AREAS_TBL", "GXT_AREAS_TBL"),        # full name, exact
    ("gxt_areas_tbl", "GXT_AREAS_TBL"),        # full name, case-insensitive
    ("  GXT_DOORS_TBL  ", "GXT_DOORS_TBL"),    # surrounding whitespace
    ("area", "GXT_AREAS_TBL"),                 # page name
    ("outputgroup", "GXT_PGMGROUPS_TBL"),      # page name
    ("time+policy", "GXT_CONTROLLERS_TBL"),    # odd page name resolves too
])
def test_resolve_full_names_and_pages(value, expected):
    assert resolve_table(value) == expected


@pytest.mark.parametrize("bad", ["garbage", "GXT_NOPE_TBL", "", "   ", "areass"])
def test_resolve_unknown_raises(bad):
    with pytest.raises(KeyError):
        resolve_table(bad)


def test_resolve_unknown_message_is_helpful():
    with pytest.raises(KeyError) as excinfo:
        resolve_table("garbage")
    assert "unknown table or alias" in str(excinfo.value)


def test_table_info_resolves_and_carries_flags():
    assert table_info("areas").pk == "AreaId"
    assert table_info("operator").session_verbs is True
    assert table_info("GXT_USERS_TBL").needs_sequence is True
    assert table_info("elevators").wxpert_gated is True
    with pytest.raises(KeyError):
        table_info("garbage")


def test_list_tables_sorted_and_complete():
    listed = catalog.list_tables()
    assert listed == sorted(EXPECTED_TABLES)
    assert all(t.startswith("GXT_") and t.endswith("_TBL") for t in listed)


def test_every_alias_maps_to_a_real_table():
    for alias, target in catalog.ALIASES.items():
        assert target in TABLES, (alias, target)


def test_sentinels():
    assert SENTINELS == {
        "NOT_SET": 2147483647,
        "INCLUDE_ALL": 4294967294,
        "ADDR_NOT_SET": 255,
    }
