"""Config backup and restore for a Protege WX controller.

`backup_config` reads every record of every generically-CRUD-able table into a
plain dict (write it to JSON with `write_backup`). `restore_config` re-applies a
backup, and by default only writes records whose fields actually differ from
what's on the panel now — so restoring to the same controller is a safe no-op
when nothing has drifted, and only the changed records get written.

Not included: operators/roles (they use special Session verbs, not the record
CRUD path) and tables with no editor. Backups DO include the users table, which
contains PINs and card numbers — treat the file as a secret.
"""
from __future__ import annotations

from . import catalog
from .client import WXClient, WXError

# Panel-managed fields — captured in a backup for reference, but never written
# back on restore (the controller maintains them itself).
READONLY_FIELDS = frozenset({"Created", "LastModified", "LastOperator", "UserLastActive"})

# Tables whose backups carry secrets (PINs, card numbers). Surfaced so the CLI
# can warn and callers can choose to exclude them.
SENSITIVE_TABLES = frozenset({"GXT_USERS_TBL"})


def backup_config(client: WXClient, tables=None, *, include_sensitive: bool = True) -> dict:
    """Read every record of every backup-able table into {table: {recid: fields}}.

    Read-only. Skips session-verb tables (operators/roles) and any table the
    controller won't serve (e.g. WXpert-gated features that aren't licensed).
    """
    names = tables if tables is not None else catalog.list_tables()
    out: dict[str, dict] = {}
    for name in names:
        info = catalog.table_info(name)
        if info.session_verbs:
            continue
        if not include_sensitive and name in SENSITIVE_TABLES:
            continue
        try:
            if info.singleton:
                recs = {"0": client.get_record(name, 0)}
            else:
                recs = {rid: client.get_record(name, rid)
                        for rid in client.list_records(name)}
        except WXError:
            continue  # unavailable table (unlicensed feature, no records, …)
        if recs:
            out[name] = recs
    return out


def _writable(fields: dict) -> dict:
    return {k: v for k, v in fields.items() if k not in READONLY_FIELDS}


def diff_record(current: dict, desired: dict) -> dict:
    """Fields in `desired` (writable) that differ from `current`."""
    cur = _writable(current)
    return {k: v for k, v in _writable(desired).items() if str(cur.get(k)) != str(v)}


def restore_config(client: WXClient, data: dict, *, tables=None,
                   dry_run: bool = False, force: bool = False) -> list[dict]:
    """Apply a backup. Returns a per-record result list.

    By default (``force=False``) each record is compared against the panel and
    only written when a writable field differs; unchanged records are skipped.
    ``dry_run`` reports what would change without writing anything.
    Each result: {table, recid, status, changed} where status is one of
    "unchanged", "updated", "would-update", "missing", "failed".
    """
    results: list[dict] = []
    for name, recs in data.items():
        if name.startswith("_"):          # skip _meta
            continue
        if tables is not None and name not in tables:
            continue
        catalog.table_info(name)          # validates the table name
        for rid, desired in recs.items():
            try:
                current = client.get_record(name, rid)
            except WXError:
                results.append({"table": name, "recid": rid, "status": "missing",
                                "changed": sorted(_writable(desired))})
                continue
            changed = _writable(desired) if force else diff_record(current, desired)
            if not changed:
                results.append({"table": name, "recid": rid, "status": "unchanged",
                                "changed": []})
                continue
            if dry_run:
                results.append({"table": name, "recid": rid, "status": "would-update",
                                "changed": sorted(changed)})
                continue
            try:
                # Submit the full desired record (minus read-only fields), matching
                # the web UI's full-record save.
                client.submit_record(name, rid, _writable(desired), action="update")
                results.append({"table": name, "recid": rid, "status": "updated",
                                "changed": sorted(changed)})
            except WXError as exc:
                results.append({"table": name, "recid": rid, "status": "failed",
                                "changed": sorted(changed), "error": str(exc)})
    return results


def summarize(data: dict) -> tuple[int, int]:
    """(table_count, record_count) for a backup dict (ignoring _meta)."""
    tables = [k for k in data if not k.startswith("_")]
    records = sum(len(data[t]) for t in tables)
    return len(tables), records
