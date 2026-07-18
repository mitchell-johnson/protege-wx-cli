"""Command-line interface for the Protege WX web-programming protocol.

Credentials come from the environment (never the command line), matching the
.env convention:

    WX_HOST      controller IP/host (default 192.168.1.2)
    WX_USER      operator username
    WX_PASSWORD  operator password   ← put this in .env; it is only used to
                                        compute SHA-1(password) locally and is
                                        never transmitted.

Read commands (list/get/status/health/…) are safe. Write and control commands
(set/create/delete and arm/disarm/lock/output/bypass/…) change a live security
system and prompt for confirmation unless you pass -y/--yes.
"""
from __future__ import annotations

import argparse
import datetime
import json
import logging
import os
import sys

try:
    from dotenv import load_dotenv
except ImportError:  # dotenv is optional
    def load_dotenv(*_a, **_k):  # type: ignore
        return False

from . import backup as backup_mod
from . import catalog, control, status, system
from .client import WXClient, AuthError, WXError

log = logging.getLogger("wxweb")

READ_ONLY_PROBES = [
    ("server time", lambda c: system.server_time(c)),
    ("site name", lambda c: system.site_name(c) or "(unset)"),
    ("licence limits", lambda c: f"{len(system.licence_limits(c))} keys"),
]


# ─── client + confirmation helpers ───

def _client_from_env() -> WXClient:
    load_dotenv()
    host = (os.environ.get("WX_HOST") or "192.168.1.2").strip()
    user = (os.environ.get("WX_USER") or "").strip()
    password = (os.environ.get("WX_PASSWORD") or "").strip()
    missing = [n for n, v in (("WX_USER", user), ("WX_PASSWORD", password)) if not v]
    if missing:
        raise SystemExit(
            "missing required env var(s): " + ", ".join(missing) +
            "\nSet them in your environment or .env (see .env.example)."
        )
    return WXClient(host, user, password)


def _confirm(action: str, args) -> bool:
    """Gate a destructive action. Returns True to proceed."""
    if getattr(args, "yes", False):
        return True
    if not sys.stdin.isatty():
        print(f"refusing to {action} without confirmation (no TTY); pass --yes to proceed",
              file=sys.stderr)
        return False
    return input(f"{action}\nProceed? [y/N] ").strip().lower() in ("y", "yes")


def _table(name: str) -> str:
    """Resolve a user-supplied table alias/name to its GXT_*_TBL name."""
    try:
        return catalog.resolve_table(name)
    except KeyError as exc:
        raise SystemExit(str(exc))


def _print_records(rows):
    if not rows:
        print("(none)")
        return
    for r in rows:
        print("  " + "  ".join(f"{k}={v}" for k, v in r.items()))


# ─── auth / info ───

def cmd_login(args) -> int:
    c = _client_from_env(); c.login()
    print(f"OK — logged in to {c.host} as {c.user} (AES session established)")
    return 0


def cmd_info(args) -> int:
    c = _client_from_env(); c.login()
    print(f"OK — logged in to {c.host} as {c.user}\n")
    for label, fn in READ_ONLY_PROBES:
        try:
            print(f"  {label:16} {fn(c)}")
        except WXError as exc:
            print(f"  {label:16} <error: {exc}>")
    troubles = system.health_troubles(c)
    print(f"  {'troubles':16} {'none (healthy)' if not troubles else f'{len(troubles)} active'}")
    return 0


def cmd_raw(args) -> int:
    c = _client_from_env(); c.login()
    print(c.query(args.payload))
    return 0


# ─── records (generic CRUD) ───

def cmd_list(args) -> int:
    c = _client_from_env(); c.login()
    records = c.list_records(_table(args.table), args.search or "")
    if not records:
        print("(no records)"); return 0
    for recid, name in records.items():
        print(f"{recid:>10}  {name}")
    return 0


def cmd_get(args) -> int:
    c = _client_from_env(); c.login()
    rec = c.get_record(_table(args.table), args.recid)
    width = max((len(k) for k in rec), default=0)
    for k, v in rec.items():
        print(f"{k.ljust(width)}  {v}")
    return 0


def _parse_assignments(pairs):
    changes = {}
    for pair in pairs:
        if "=" not in pair:
            raise SystemExit(f"bad assignment {pair!r}; expected key=value")
        k, v = pair.split("=", 1)
        changes[k] = v
    return changes


def cmd_set(args) -> int:
    changes = _parse_assignments(args.assignments)
    table = _table(args.table)
    c = _client_from_env(); c.login()
    before = c.get_record(table, args.recid)
    lines = [f"  {k}: {before.get(k, '<absent>')!r} -> {v!r}" for k, v in changes.items()]
    if not _confirm(f"Update {table} RecId={args.recid}:\n" + "\n".join(lines), args):
        print("aborted"); return 1
    print(f"panel replied: {c.update_fields(table, args.recid, changes)}")
    return 0


def cmd_create(args) -> int:
    fields = _parse_assignments(args.assignments)
    table = _table(args.table)
    c = _client_from_env(); c.login()
    if not _confirm(f"Create a new record in {table} with {fields}", args):
        print("aborted"); return 1
    print(f"panel replied: {c.create_record(table, fields)}")
    return 0


def cmd_delete(args) -> int:
    table = _table(args.table)
    c = _client_from_env(); c.login()
    name = c.list_records(table).get(str(args.recid), "?")
    if not _confirm(f"DELETE {table} RecId={args.recid} ({name})", args):
        print("aborted"); return 1
    print(f"panel replied: {c.delete_record(table, args.recid)}")
    return 0


def cmd_tables(args) -> int:
    for name in catalog.list_tables():
        info = catalog.table_info(name)
        flags = [f for f in ("session_verbs", "needs_sequence", "singleton",
                             "type_switched", "wxpert_gated") if getattr(info, f)]
        print(f"{info.page:24} {name:32} pk={info.pk}" + (f"  [{', '.join(flags)}]" if flags else ""))
    return 0


# ─── control (all destructive) ───

def _resolve_and_confirm(c, table, recid, verb, args) -> bool:
    name = control.resolve_name(c, table, recid)
    tag = f" ({name})" if name else ""
    return _confirm(f"{verb} on {table} RecId={recid}{tag}", args)


def cmd_arm(args) -> int:
    c = _client_from_env(); c.login()
    if not _resolve_and_confirm(c, control.AREAS, args.area, f"ARM ({args.mode})", args):
        print("aborted"); return 1
    control.arm_area(c, args.area, args.mode)
    print("OK — arm accepted"); return 0


def cmd_disarm(args) -> int:
    c = _client_from_env(); c.login()
    if not _resolve_and_confirm(c, control.AREAS, args.area, "DISARM", args):
        print("aborted"); return 1
    control.disarm_area(c, args.area)
    print("OK — disarm accepted"); return 0


def cmd_silence(args) -> int:
    c = _client_from_env(); c.login()
    if not _resolve_and_confirm(c, control.AREAS, args.area, "SILENCE alarm", args):
        print("aborted"); return 1
    control.silence_area(c, args.area)
    print("OK — silence accepted"); return 0


def cmd_lock(args) -> int:
    c = _client_from_env(); c.login()
    if not _resolve_and_confirm(c, control.DOORS, args.door, "LOCK", args):
        print("aborted"); return 1
    control.lock_door(c, args.door)
    print("OK — lock accepted"); return 0


def cmd_unlock(args) -> int:
    c = _client_from_env(); c.login()
    if not _resolve_and_confirm(c, control.DOORS, args.door, "UNLOCK", args):
        print("aborted"); return 1
    control.unlock_door(c, args.door)
    print("OK — unlock accepted"); return 0


def cmd_output(args) -> int:
    c = _client_from_env(); c.login()
    state = args.state.lower()
    if state in ("on", "off"):
        verb = f"output {state}"
    else:
        try:
            int(state)
        except ValueError:
            raise SystemExit("output state must be 'on', 'off', or a number of seconds")
        verb = f"output on for {state}s"
    if not _resolve_and_confirm(c, control.OUTPUTS, args.output, verb.upper(), args):
        print("aborted"); return 1
    if state == "on":
        control.output_on(c, args.output)
    elif state == "off":
        control.output_off(c, args.output)
    else:
        control.output_on_timed(c, args.output, int(state))
    print("OK — output command accepted"); return 0


def cmd_bypass(args) -> int:
    c = _client_from_env(); c.login()
    verb = "BYPASS (permanent)" if args.permanent else "BYPASS (until disarm)"
    if not _resolve_and_confirm(c, control.INPUTS, args.input, verb, args):
        print("aborted"); return 1
    control.bypass_input(c, args.input, permanent=args.permanent)
    print("OK — bypass accepted"); return 0


def cmd_unbypass(args) -> int:
    c = _client_from_env(); c.login()
    if not _resolve_and_confirm(c, control.INPUTS, args.input, "REMOVE BYPASS", args):
        print("aborted"); return 1
    control.unbypass_input(c, args.input)
    print("OK — un-bypass accepted"); return 0


def cmd_control(args) -> int:
    """Generic control: control <table> <recid> <verb> [--data1 --data2]."""
    table = _table(args.table)
    verbs = control.COMMANDS.get(table)
    if verbs is None:
        raise SystemExit(f"{table} has no control verbs; known: {sorted(control.COMMANDS)}")
    if args.verb not in verbs:
        raise SystemExit(f"unknown verb {args.verb!r} for {table}; valid: {sorted(verbs)}")
    c = _client_from_env(); c.login()
    if not _resolve_and_confirm(c, table, args.recid, args.verb, args):
        print("aborted"); return 1
    control.control(c, table, args.recid, verbs[args.verb], data1=args.data1, data2=args.data2)
    print("OK — command accepted"); return 0


# ─── status / system (read-only) ───

def cmd_status(args) -> int:
    c = _client_from_env(); c.login()
    _print_records(status.status(c, args.type))
    return 0


def cmd_health(args) -> int:
    c = _client_from_env(); c.login()
    for k, v in system.health_values(c).items():
        print(f"{k:24} {v}")
    troubles = system.health_troubles(c)
    print("\ntroubles:", "none (healthy)" if not troubles else "")
    for t in troubles:
        print(f"  - {t}")
    return 0


def cmd_licence(args) -> int:
    c = _client_from_env(); c.login()
    for k, v in sorted(system.licence_limits(c).items()):
        print(f"{k:28} {v}")
    return 0


def cmd_modules(args) -> int:
    c = _client_from_env(); c.login()
    print(system.module_list_typed(c) if args.typed else system.module_list(c))
    return 0


def cmd_events(args) -> int:
    c = _client_from_env(); c.login()
    fn = {"latest": system.events_latest, "update": system.events_update,
          "previous": system.events_previous}[args.which]
    print(fn(c))
    return 0


def cmd_operators(args) -> int:
    c = _client_from_env(); c.login()
    for oid, name in system.list_operators(c).items():
        print(f"{oid:>6}  {name}")
    return 0


# ─── backup / restore ───

def cmd_backup(args) -> int:
    c = _client_from_env(); c.login()
    print(f"reading config from {c.host} …")
    data = backup_mod.backup_config(c, include_sensitive=not args.no_sensitive)
    n_tables, n_records = backup_mod.summarize(data)
    out = {
        "_meta": {
            "tool": "wxweb backup",
            "host": c.host,
            "created": datetime.datetime.now().isoformat(timespec="seconds"),
            "tables": n_tables,
            "records": n_records,
            "sensitive": (not args.no_sensitive),
            "note": ("Contains configuration for this controller. If 'sensitive' "
                     "is true this includes user PINs and card numbers — keep it secret."),
        },
        **data,
    }
    with open(args.file, "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
    print(f"wrote {n_records} records across {n_tables} tables to {args.file}")
    if not args.no_sensitive:
        print("NOTE: this file contains user PINs / card numbers — keep it secure "
              "(use --no-sensitive to omit the users table).")
    return 0


def cmd_restore(args) -> int:
    with open(args.file) as f:
        data = json.load(f)
    tables = args.table or None
    if tables:
        for t in tables:
            catalog.table_info(t)  # validate names up front
    c = _client_from_env(); c.login()

    # Always compute the diff first (a dry-run pass) so we can show the user
    # exactly what would change before writing anything.
    preview = backup_mod.restore_config(c, data, tables=tables, dry_run=True, force=args.force)
    changes = [r for r in preview if r["status"] in ("would-update", "missing")]
    if not changes:
        print("nothing to restore — panel already matches the backup"); return 0
    print(f"{len(changes)} record(s) would change:")
    for r in changes[:50]:
        print(f"  {r['status']:12} {r['table']} RecId={r['recid']}  fields={r['changed']}")
    if len(changes) > 50:
        print(f"  … and {len(changes) - 50} more")
    if args.dry_run:
        return 0
    if not _confirm(f"Apply {len(changes)} change(s) to {c.host}", args):
        print("aborted"); return 1

    results = backup_mod.restore_config(c, data, tables=tables, force=args.force)
    updated = [r for r in results if r["status"] == "updated"]
    failed = [r for r in results if r["status"] == "failed"]
    print(f"\nupdated {len(updated)} record(s); {len(failed)} failed")
    for r in failed:
        print(f"  FAILED {r['table']} RecId={r['recid']}: {r.get('error')}")
    return 1 if failed else 0


# ─── parser ───

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wxweb", description="ICT Protege WX web-programming CLI")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    p.add_argument("-y", "--yes", action="store_true", help="skip confirmation on writes/control")
    sub = p.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help):
        sp = sub.add_parser(name, help=help); sp.set_defaults(func=fn); return sp

    add("login", cmd_login, "verify credentials / establish a session")
    add("info", cmd_info, "log in and show a status summary")
    add("tables", cmd_tables, "list all record tables (page, name, pk, flags)")

    r = add("raw", cmd_raw, "send a raw command payload, print the decrypted reply")
    r.add_argument("payload")

    lst = add("list", cmd_list, "list records of a table (RecId -> Name)")
    lst.add_argument("table"); lst.add_argument("search", nargs="?", default="")

    g = add("get", cmd_get, "dump one record's fields")
    g.add_argument("table"); g.add_argument("recid")

    st = add("set", cmd_set, "read-modify-write fields on a record")
    st.add_argument("table"); st.add_argument("recid")
    st.add_argument("assignments", nargs="+", metavar="key=value")

    cr = add("create", cmd_create, "insert a new record")
    cr.add_argument("table"); cr.add_argument("assignments", nargs="+", metavar="key=value")

    dl = add("delete", cmd_delete, "delete a record")
    dl.add_argument("table"); dl.add_argument("recid")

    # control (destructive)
    a = add("arm", cmd_arm, "arm an area")
    a.add_argument("area"); a.add_argument("mode", nargs="?", default="away",
                                           choices=sorted(control.ARM_MODES))
    d = add("disarm", cmd_disarm, "disarm an area"); d.add_argument("area")
    s = add("silence", cmd_silence, "silence a sounding area alarm"); s.add_argument("area")
    lk = add("lock", cmd_lock, "lock a door"); lk.add_argument("door")
    ul = add("unlock", cmd_unlock, "unlock a door"); ul.add_argument("door")
    o = add("output", cmd_output, "switch an output: on | off | <seconds>")
    o.add_argument("output"); o.add_argument("state")
    b = add("bypass", cmd_bypass, "bypass an input")
    b.add_argument("input"); b.add_argument("--permanent", action="store_true")
    ub = add("unbypass", cmd_unbypass, "remove bypass from an input"); ub.add_argument("input")
    ct = add("control", cmd_control, "generic control: <table> <recid> <verb>")
    ct.add_argument("table"); ct.add_argument("recid"); ct.add_argument("verb")
    ct.add_argument("--data1"); ct.add_argument("--data2")

    # status / system (read-only)
    stt = add("status", cmd_status, "live status of a type (areas/doors/inputs/outputs/…)")
    stt.add_argument("type")
    add("health", cmd_health, "controller health values + active troubles")
    add("licence", cmd_licence, "licensed maximums")
    m = add("modules", cmd_modules, "connected hardware modules")
    m.add_argument("--typed", action="store_true", help="include module sub-types")
    ev = add("events", cmd_events, "read the event log")
    ev.add_argument("which", nargs="?", default="latest", choices=["latest", "update", "previous"])
    add("operators", cmd_operators, "list operators")

    bk = add("backup", cmd_backup, "read the whole config to a JSON file")
    bk.add_argument("file")
    bk.add_argument("--no-sensitive", action="store_true",
                    help="omit the users table (PINs/cards) from the backup")

    rs = add("restore", cmd_restore, "apply a JSON backup (only writes records that differ)")
    rs.add_argument("file")
    rs.add_argument("--table", action="append", help="restore only this table (repeatable)")
    rs.add_argument("--dry-run", action="store_true", help="show what would change, write nothing")
    rs.add_argument("--force", action="store_true", help="rewrite every record, not just diffs")

    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(levelname)s %(name)s: %(message)s",
    )
    try:
        return args.func(args)
    except AuthError as exc:
        print(f"login failed: {exc}", file=sys.stderr); return 3
    except WXError as exc:
        print(f"error: {exc}", file=sys.stderr); return 1


if __name__ == "__main__":
    raise SystemExit(main())
