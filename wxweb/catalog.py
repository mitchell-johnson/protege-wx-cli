"""Static catalog of the Protege WX record tables — pure data, no network.

The generic CRUD verbs in :mod:`wxweb.client` (``list_records`` / ``get_record``
/ ``submit_record`` / ``delete_record``) operate on any table by its canonical
``GXT_*_TBL`` name. This module is the lookup layer the CLI sits on top of it:

* it maps friendly aliases and web-UI page names onto the canonical names, and
* it records the per-table quirks the CLI must respect — tables edited through
  ``Type=Session`` verbs instead of generic CRUD, submits that need a trailing
  ``&Sequence=``, singletons pinned to ``RecId=0``, type-switched records, and
  features that only exist on a WXpert-licensed panel.

Everything here is derived from the recon reference (recon/tables.md); see the
per-entry ``note`` for anything that could not be pinned down from a dedicated
editor. No credentials, hosts, or PII belong in this file.
"""
from __future__ import annotations

from dataclasses import dataclass

__all__ = [
    "TableInfo",
    "TABLES",
    "SENTINELS",
    "ALIASES",
    "list_tables",
    "list_aliases",
    "table_info",
    "resolve_table",
]


# Magic field values the WX firmware uses in record payloads. The CLI reads
# these back when rendering records and writes them when clearing a field.
SENTINELS: dict[str, int] = {
    "NOT_SET": 2147483647,        # 0x7FFFFFFF — "Not Set" / no selection
    "INCLUDE_ALL": 4294967294,    # 0xFFFFFFFE — "Include All" wildcard
    "ADDR_NOT_SET": 255,          # 0xFF       — module address not assigned
}


@dataclass(frozen=True)
class TableInfo:
    """One WX record table and the quirks the CLI must honour.

    Attributes:
        table:          canonical ``GXT_*_TBL`` name (the ``SubType`` on the wire).
        page:           the web-UI page/form that edits the record.
        pk:             primary-key field within the record's field set.
        needs_sequence: submit requires a trailing ``&Sequence=`` (empty on this
                        firmware) — user / accesslevel / eventreport.
        session_verbs:  edited via ``Type=Session`` verbs, NOT generic
                        Submit/Delete — operators and roles.
        singleton:      a single fixed record, always addressed as ``RecId=0``.
        type_switched:  only the active sub-type's fields are submitted
                        (service by ServiceType, programmable function by Type).
        wxpert_gated:   feature only present when the panel is WXpert-licensed.
        note:           free-text caveats (form-id != pk, FK-only tables, etc.).
    """

    table: str
    page: str
    pk: str
    needs_sequence: bool = False
    session_verbs: bool = False
    singleton: bool = False
    type_switched: bool = False
    wxpert_gated: bool = False
    note: str = ""


# ─── the tables ───────────────────────────────────────────────────────────
#
# Ordered as recon/tables.md lists them. The first 36 have dedicated editors
# (full page + PK). The final 5 are FK-target tables with no dedicated editor
# (List/Detail only) — their page/pk follow the naming convention rather than a
# verified form, which their `note` records.
_ALL: tuple[TableInfo, ...] = (
    # -- records with dedicated editors --
    TableInfo("GXT_AREAS_TBL", "area", "AreaId",
              note="ClientCode is hex-encoded on the wire"),
    TableInfo("GXT_AREAGROUPS_TBL", "areagroup", "AreaGroupId"),
    TableInfo("GXT_DOORS_TBL", "door", "DoorId"),
    TableInfo("GXT_DOORGROUPS_TBL", "doorgroup", "DoorGroupId"),
    TableInfo("GXT_DOORTYPES_TBL", "doortype", "DoorTypeId"),
    TableInfo("GXT_INPUTS_TBL", "input", "InputId",
              note="Area1..4 -> GXT_AREAS_TBL; ZoneType1..4 -> GXT_INPUTTYPES_TBL"),
    TableInfo("GXT_INPUTTYPES_TBL", "inputtype", "InputTypeId"),
    TableInfo("GXT_TROUBLEINPUTS_TBL", "troubleinput", "TroubleInputId"),
    TableInfo("GXT_PGMS_TBL", "output", "PGMId",
              note="form id != pk (page 'output')"),
    TableInfo("GXT_PGMGROUPS_TBL", "outputgroup", "PGMGroupId",
              note="form id != pk (page 'outputgroup')"),
    TableInfo("GXT_KEYPADS_TBL", "keypad", "KeypadId"),
    TableInfo("GXT_KEYPADGROUPS_TBL", "keypadgroup", "KeypadGroupId"),
    TableInfo("GXT_MENUGROUPS_TBL", "menugroup", "MenuGroupId"),
    TableInfo("GXT_USERS_TBL", "user", "UserId", needs_sequence=True),
    TableInfo("GXT_ACCESSLEVELS_TBL", "accesslevel", "AccessLevelId",
              needs_sequence=True),
    TableInfo("GXT_CREDENTIALTYPES_TBL", "credentialtype", "CredentialTypeId"),
    TableInfo("GXT_SCHEDULES_TBL", "schedule", "ScheduleId"),
    TableInfo("GXT_HOLIDAYGROUPS_TBL", "holidaygroup", "HolidayGroupId"),
    TableInfo("GXT_READERUNITS_TBL", "reader", "ReaderUnitId",
              note="form id != pk (page 'reader')"),
    TableInfo("GXT_READEREXPANDERS_TBL", "readerexpander", "ReaderExpanderId"),
    TableInfo("GXT_INPUTEXPANDERS_TBL", "inputexpander", "InputExpanderId"),
    TableInfo("GXT_ANALOGEXPANDERS_TBL", "analogexpander", "AnalogExpanderId"),
    TableInfo("GXT_CAMERAS_TBL", "camera", "CameraId"),
    TableInfo("GXT_ELEVATORCARS_TBL", "elevator", "ElevatorCarId",
              wxpert_gated=True, note="form id != pk (page 'elevator')"),
    TableInfo("GXT_FLOORS_TBL", "floor", "FloorId", wxpert_gated=True),
    TableInfo("GXT_FLOORGROUPS_TBL", "floorgroup", "FloorGroupId",
              wxpert_gated=True),
    TableInfo("GXT_ELEVATORGROUPS_TBL", "elevatorgroup", "ElevatorGroupId",
              wxpert_gated=True),
    TableInfo("GXT_AUTOMATION_TBL", "automation", "AutomationId",
              note="gated on the WXNumAutomations licence count"),
    TableInfo("GXT_PROGRAMMABLEFUNCTIONS_TBL", "programmablefunction",
              "ProgrammableFunctionId", type_switched=True, wxpert_gated=True,
              note="type-switched by Type"),
    TableInfo("GXT_SERVICES_TBL", "service", "ServiceId", type_switched=True,
              note="type-switched by ServiceType; ClientCode1/ClientCode5 hex on wire"),
    TableInfo("GXT_PHONENUMBERS_TBL", "phonenumber", "PhoneNumberId"),
    TableInfo("GXT_EVENTREPORTS_TBL", "eventreport", "EventReportId",
              needs_sequence=True, note="form id = ReportId (!= pk)"),
    TableInfo("GXT_OPERATORS_TBL", "operator", "OperatorId", session_verbs=True,
              note="Session verbs GetOperator/SaveOperator/DeleteOperator, not generic CRUD"),
    TableInfo("GXT_ROLES_TBL", "role", "RoleId", session_verbs=True,
              note="WX Session verbs GetRole/SaveRole, not generic CRUD"),
    TableInfo("GXT_CONTROLLERS_TBL", "time+policy", "ControllerId",
              singleton=True, note="singleton, addressed as RecId=0"),
    TableInfo("GXT_SITEDETAILS_TBL", "license", "RecId", singleton=True,
              note="singleton, addressed as RecId=0; pk field name not given in recon"),

    # -- FK-target tables: List/Detail only, no dedicated editor --
    # page/pk follow the GXT naming convention (not verified from a form).
    TableInfo("GXT_RECORDGROUPS_TBL", "recordgroup", "RecordGroupId",
              note="FK-target, List/Detail only; page/pk by convention"),
    TableInfo("GXT_DATAVALUES_TBL", "datavalue", "DataValueId",
              note="FK-target, List/Detail only; page/pk by convention"),
    TableInfo("GXT_CONTROLLERSETTINGS_TBL", "controllersetting", "RecId",
              singleton=True,
              note="FK-target, List/Detail only; singleton addressed as RecId=0"),
    TableInfo("GXT_OPERATORNAMES_TBL", "operatorname", "OperatorNameId",
              note="FK-target, List/Detail only; page/pk by convention"),
    TableInfo("GXT_PGMEXPANDERS_TBL", "pgmexpander", "PGMExpanderId",
              note="FK-target, List/Detail only; no controller; page/pk by convention"),
)

#: Canonical ``GXT_*_TBL`` name -> :class:`TableInfo`.
TABLES: dict[str, TableInfo] = {t.table: t for t in _ALL}


# Synonyms that are not simply the page name (or page name + "s"), which are
# registered automatically below. Keys are lower-case.
_EXTRA_ALIASES: dict[str, str] = {
    "controller": "GXT_CONTROLLERS_TBL",
    "controllers": "GXT_CONTROLLERS_TBL",
    "pgm": "GXT_PGMS_TBL",
    "pgms": "GXT_PGMS_TBL",
    "pgmgroup": "GXT_PGMGROUPS_TBL",
    "pgmgroups": "GXT_PGMGROUPS_TBL",
    "readerunit": "GXT_READERUNITS_TBL",
    "readerunits": "GXT_READERUNITS_TBL",
    "elevatorcar": "GXT_ELEVATORCARS_TBL",
    "elevatorcars": "GXT_ELEVATORCARS_TBL",
    "licence": "GXT_SITEDETAILS_TBL",      # NZ/UK spelling of the "license" page
    "licences": "GXT_SITEDETAILS_TBL",
    "sitedetail": "GXT_SITEDETAILS_TBL",
    "sitedetails": "GXT_SITEDETAILS_TBL",
    "pf": "GXT_PROGRAMMABLEFUNCTIONS_TBL",
    "pfs": "GXT_PROGRAMMABLEFUNCTIONS_TBL",
    "trouble": "GXT_TROUBLEINPUTS_TBL",
    "controllersettings": "GXT_CONTROLLERSETTINGS_TBL",
}


def _build_aliases() -> dict[str, str]:
    """Alias -> canonical table name. Page name and page+"s" for every table,
    plus the curated synonyms above. Pages are unique so there are no clashes."""
    out: dict[str, str] = {}
    for t in TABLES.values():
        page = t.page.lower()
        out.setdefault(page, t.table)
        out.setdefault(page + "s", t.table)
    out.update(_EXTRA_ALIASES)
    return out


#: Every recognised alias (page names, plurals, and curated synonyms).
ALIASES: dict[str, str] = _build_aliases()


def list_tables() -> list[str]:
    """All canonical ``GXT_*_TBL`` names, sorted."""
    return sorted(TABLES)


def list_aliases() -> list[str]:
    """All recognised aliases (page names, plurals, synonyms), sorted."""
    return sorted(ALIASES)


def resolve_table(alias: str) -> str:
    """Map an alias, page name, or full table name to its canonical name.

    Accepts a short alias (``"areas"``, ``"outputs"``), a web-UI page name
    (``"output"``, ``"time+policy"``), or the full ``GXT_*_TBL`` name in any
    case. Raises :class:`KeyError` with a helpful message if unrecognised.
    """
    if not alias or not alias.strip():
        raise KeyError("empty table name/alias")
    key = alias.strip()
    if key.upper() in TABLES:            # full canonical name (case-insensitive)
        return key.upper()
    canonical = ALIASES.get(key.lower())  # alias or page name
    if canonical is not None:
        return canonical
    raise KeyError(
        f"unknown table or alias {alias!r}; expected a GXT_*_TBL name, a page "
        f"name, or an alias such as 'areas', 'doors', 'outputs', 'users' "
        f"(see catalog.list_aliases())"
    )


def table_info(name_or_alias: str) -> TableInfo:
    """Return the :class:`TableInfo` for an alias, page name, or full name.

    Raises :class:`KeyError` if the name does not resolve to a known table.
    """
    return TABLES[resolve_table(name_or_alias)]
