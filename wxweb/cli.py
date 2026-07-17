"""Command-line interface for the Protege WX web-programming protocol.

Credentials come from the environment (never the command line), matching the
existing bridge's .env convention:

    WX_HOST      controller IP/host (default 192.168.1.2)
    WX_USER      operator username
    WX_PASSWORD  operator password   ← put this in .env yourself; it is only
                                        used to compute SHA-1(password) locally
                                        and is never transmitted.

Examples:
    python -m wxweb login
    python -m wxweb info
    python -m wxweb raw "Request&Type=System&SubType=LicenceLimits"
"""
from __future__ import annotations

import argparse
import logging
import os
import sys

try:
    from dotenv import load_dotenv
except ImportError:  # dotenv is optional for the CLI
    def load_dotenv(*_a, **_k):  # type: ignore
        return False

from .client import WXClient, AuthError, WXError

log = logging.getLogger("wxweb")

# A few read-only probes used by `info` to prove the session end-to-end.
READ_ONLY_PROBES = [
    ("server time", "Command&Type=Session&SubType=ServerTime"),
    ("operator", "Command&Type=Session&SubType=GetOperatorDetails"),
    ("licence limits", "Request&Type=System&SubType=LicenceLimits"),
]


def _client_from_env() -> WXClient:
    load_dotenv()
    host = (os.environ.get("WX_HOST") or "192.168.1.2").strip()
    user = (os.environ.get("WX_USER") or "").strip()
    password = (os.environ.get("WX_PASSWORD") or "").strip()
    missing = [n for n, v in (("WX_USER", user), ("WX_PASSWORD", password)) if not v]
    if missing:
        raise SystemExit(
            "missing required env var(s): " + ", ".join(missing) +
            "\nSet them in your environment or .env (see wxweb/README.md)."
        )
    return WXClient(host, user, password)


def cmd_login(args) -> int:
    c = _client_from_env()
    c.login()
    print(f"OK — logged in to {c.host} as {c.user} (AES session established)")
    return 0


def cmd_info(args) -> int:
    c = _client_from_env()
    c.login()
    print(f"OK — logged in to {c.host} as {c.user}\n")
    for label, payload in READ_ONLY_PROBES:
        try:
            resp = c.query(payload)
        except WXError as exc:
            resp = f"<error: {exc}>"
        print(f"── {label} ──")
        print(resp if resp else "(empty)")
        print()
    return 0


def cmd_raw(args) -> int:
    c = _client_from_env()
    c.login()
    resp = c.query(args.payload)
    print(resp)
    return 0


def cmd_list(args) -> int:
    c = _client_from_env()
    c.login()
    records = c.list_records(args.table, args.search or "")
    if not records:
        print("(no records)")
        return 0
    for recid, name in records.items():
        print(f"{recid:>10}  {name}")
    return 0


def cmd_get(args) -> int:
    c = _client_from_env()
    c.login()
    rec = c.get_record(args.table, args.recid)
    width = max((len(k) for k in rec), default=0)
    for k, v in rec.items():
        print(f"{k.ljust(width)}  {v}")
    return 0


def cmd_set(args) -> int:
    changes = {}
    for pair in args.assignments:
        if "=" not in pair:
            raise SystemExit(f"bad assignment {pair!r}; expected key=value")
        k, v = pair.split("=", 1)
        changes[k] = v
    c = _client_from_env()
    c.login()
    before = c.get_record(args.table, args.recid)
    print(f"Record {args.table} RecId={args.recid} — changes:")
    for k, v in changes.items():
        print(f"  {k}: {before.get(k, '<absent>')!r} -> {v!r}")
    resp = c.update_fields(args.table, args.recid, changes)
    print(f"panel replied: {resp}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="wxweb", description="ICT Protege WX web-programming CLI")
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("login", help="test credentials / establish a session").set_defaults(func=cmd_login)
    sub.add_parser("info", help="log in and run read-only probes").set_defaults(func=cmd_info)

    raw = sub.add_parser("raw", help="send a raw command payload and print the decrypted reply")
    raw.add_argument("payload", help='e.g. "Request&Type=System&SubType=LicenceLimits"')
    raw.set_defaults(func=cmd_raw)

    lst = sub.add_parser("list", help="list records of a table (RecId → Name)")
    lst.add_argument("table", help="e.g. GXT_AREAS_TBL, GXT_INPUTS_TBL, GXT_KEYPADS_TBL")
    lst.add_argument("search", nargs="?", default="", help="optional search filter")
    lst.set_defaults(func=cmd_list)

    get = sub.add_parser("get", help="dump one record's fields")
    get.add_argument("table")
    get.add_argument("recid")
    get.set_defaults(func=cmd_get)

    st = sub.add_parser("set", help="read-modify-write fields on a record (asks the panel to save)")
    st.add_argument("table")
    st.add_argument("recid")
    st.add_argument("assignments", nargs="+", metavar="key=value",
                    help='e.g. DefaultDisplayLineOne="  Reception  "')
    st.set_defaults(func=cmd_set)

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
        print(f"login failed: {exc}", file=sys.stderr)
        return 3
    except WXError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
