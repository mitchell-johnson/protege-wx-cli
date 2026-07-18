"""Session, system, health, event and operator/role management for Protege WX.

These build on :class:`wxweb.client.WXClient`: each function assembles a payload
string and calls ``client.query(...)``, which AES-encrypts it (auto-appending
``&Sequence=``), sends the GET, and returns the decrypted reply. Most functions
here are read-only; the writes (operator/role management) are collected in
:data:`DESTRUCTIVE` so the CLI can gate them behind a confirmation.

Operator passwords
------------------
The panel stores ``SHA-1(password)``. :func:`save_operator` therefore takes an
ALREADY-HASHED digest (or :data:`KEEP_PASSWORD` to leave it unchanged), never a
plaintext. A plaintext password must never reach ``argv`` (it would show up in
the process list and shell history): the CLI reads it from a prompt or an
environment variable and calls :func:`hash_operator_password` before
:func:`save_operator`.
"""
from __future__ import annotations

from urllib.parse import quote

from . import crypto
from .client import WXClient, WXError, parse_kv

# Sentinel accepted by save_operator's password field to keep the stored one.
KEEP_PASSWORD = "********"

# Function names whose effects the panel cannot undo; the CLI must confirm these.
DESTRUCTIVE = {"save_operator", "delete_operator", "save_role"}

# Replies the panel uses to mean "nothing / denied" rather than real data.
_EMPTY_REPLIES = ("", "<no response>", "Request Failed", "FAIL")


# ─── session / system / health (read-only) ───

def server_time(client: WXClient) -> int:
    """Panel clock as a Unix epoch (seconds).

    Reply is ``ts=<epoch>``. Unlike the other reads, the panel handles
    ``ServerTime`` UNENCRYPTED even post-login (the web UI sends it with
    encryption off), so this uses ``client.query_plain``; an encrypted
    ServerTime is rejected with "Invalid Command Type".
    """
    raw = client.query_plain("Command&Type=Session&SubType=ServerTime")
    kv = parse_kv(raw)
    if "ts" not in kv:
        raise WXError(f"unexpected ServerTime reply: {raw!r}")
    try:
        return int(kv["ts"])
    except ValueError as exc:
        raise WXError(f"non-numeric ServerTime reply: {raw!r}") from exc


def heartbeat(client: WXClient) -> bool:
    """Keep-alive ping; ``True`` while the session is still valid.

    The panel only distinguishes a live session from ``<invalid session>`` here,
    and ``client.query`` already turns that into a ``SessionError``, so any other
    reply means the session is good.
    """
    raw = client.query("Command&Type=Session&SubType=Heartbeat")
    return raw.strip().upper() != "FAIL"


def health_values(client: WXClient) -> dict[str, str]:
    """Controller health values (serial number, firmware type/version, ...)."""
    return parse_kv(client.query("Request&Type=Health&SubType=Values"))


def health_troubles(client: WXClient) -> list[str]:
    """Active trouble conditions, one string per trouble.

    An empty list means healthy (the panel replies ``<no response>``); otherwise
    the reply is an ``&``-joined list of trouble descriptions.
    """
    raw = client.query("Request&Type=Health&SubType=List")
    if raw.strip() in _EMPTY_REPLIES:
        return []
    return [t for t in raw.split("&") if t]


def licence_limits(client: WXClient) -> dict[str, str]:
    """Licensed maximums for this controller (users, doors, ...)."""
    return parse_kv(client.query("Request&Type=System&SubType=LicenceLimits"))


def site_name(client: WXClient) -> str:
    """The site's display name (reply is ``SiteName=<...>``)."""
    return parse_kv(client.query("Command&Type=Session&SubType=SiteName")).get(
        "SiteName", ""
    )


# ─── event log ───

def _events(client: WXClient, subtype: str) -> str:
    """Raw event-log reply for an ``Events`` subtype (panel-defined format)."""
    return client.query(f"Request&Type=Events&SubType={subtype}")


def events_latest(client: WXClient) -> str:
    """Most recent batch of events (raw panel text)."""
    return _events(client, "Latest")


def events_update(client: WXClient) -> str:
    """Events accumulated since the last poll (raw panel text)."""
    return _events(client, "Update")


def events_previous(client: WXClient) -> str:
    """Previous (older) page of events, for paging backwards (raw panel text)."""
    return _events(client, "Previous")


def export_events_csv(client: WXClient, start_iso: str, end_iso: str) -> str:
    """Export the event log between two ISO timestamps as CSV text.

    ``start_iso`` / ``end_iso`` are ``YYYY-MM-DDThh:mm:ss`` strings, passed on
    the wire verbatim (the panel accepts the colons; matches the web UI's
    ``StartDate=<a>&EndDate=<b>``).
    """
    return client.query(
        "Request&Type=Events&SubType=ExportCSV"
        f"&StartDate={start_iso}&EndDate={end_iso}"
    )


# ─── connected modules ───

def module_list(client: WXClient) -> str:
    """List of connected hardware modules (raw panel text)."""
    return client.query("Request&Type=Modules&SubType=List")


def module_list_typed(client: WXClient) -> str:
    """Connected modules including each module's sub-type (raw panel text)."""
    return client.query("Request&Type=Modules&SubType=ListWithSubType")


# ─── operators (Session verbs, not the generic record CRUD) ───

def list_operators(client: WXClient, search: str = "") -> dict[str, str]:
    """List operators as ``{OperatorId: Name}`` (optionally filtered)."""
    raw = client.query(
        f"Command&Type=Session&SubType=ListOperators&str={quote(search, safe='')}"
    )
    if raw.strip() in _EMPTY_REPLIES:
        return {}
    return parse_kv(raw)


def get_operator(client: WXClient, operator_id) -> dict[str, str]:
    """Fetch one operator's fields by id."""
    raw = client.query(
        f"Command&Type=Session&SubType=GetOperator&OperatorId={operator_id}"
    )
    if raw.strip() in _EMPTY_REPLIES:
        raise WXError(f"no operator with OperatorId={operator_id}")
    return parse_kv(raw)


def resolve_operator(client: WXClient, operator_id) -> str:
    """Best-effort human label for an operator, e.g. to confirm before deleting.

    Never raises: falls back to ``OperatorId=<id>`` if the record can't be read.
    """
    try:
        rec = get_operator(client, operator_id)
    except WXError:
        return f"OperatorId={operator_id}"
    return rec.get("Name") or rec.get("UserName") or f"OperatorId={operator_id}"


def hash_operator_password(plaintext: str) -> str:
    """SHA-1 hex of an operator password, for :func:`save_operator`'s digest arg.

    SECURITY: never pass a plaintext operator password as a CLI argument — it
    would be visible in the process list (``argv``) and shell history. The CLI
    must read it from a prompt or an environment variable, call this to obtain
    the digest, and hand only the digest (or :data:`KEEP_PASSWORD`) onwards.
    """
    return crypto.sha1_hex(plaintext)


def save_operator(
    client: WXClient,
    *,
    name: str,
    username: str,
    password_sha1: str,
    role,
    operator_id="",
    action: str = "update",
    timeout: int = 0,
    language: str = "en",
    timeout_enabled: bool = False,
) -> bool:
    """Create or update an operator. DESTRUCTIVE. Returns ``True`` on ``OK``.

    ``operator_id`` is empty for an insert (``action="insert"``) or the existing
    id for an update. ``password_sha1`` MUST be a 40-char SHA-1 hex digest (see
    :func:`hash_operator_password`) or :data:`KEEP_PASSWORD` to keep the current
    password — this function deliberately refuses a plaintext so one cannot leak
    via ``argv``. Keyword-only for the same reason.
    """
    if action not in ("insert", "update"):
        raise ValueError(f"action must be 'insert' or 'update', not {action!r}")
    if password_sha1 != KEEP_PASSWORD and not _is_sha1_hex(password_sha1):
        raise ValueError(
            "password_sha1 must be a 40-char SHA-1 hex digest (use "
            "hash_operator_password) or KEEP_PASSWORD to leave it unchanged; "
            "never pass a plaintext password here"
        )
    payload = (
        "Command&Type=Session&SubType=SaveOperator"
        f"&OperatorId={operator_id}"
        f"&action={action}"
        f"&Name={quote(str(name), safe='')}"
        f"&UserName={quote(str(username), safe='')}"
        f"&Timeout={timeout}"
        f"&Password={password_sha1}"
        f"&Language={language}"
        f"&Role={role}"
        f"&TimeoutEnabled={_wire_bool(timeout_enabled)}"
    )
    return _require_ok(client.query(payload), f"save operator {operator_id or '(new)'}")


def delete_operator(client: WXClient, operator_id) -> bool:
    """Delete an operator by id. DESTRUCTIVE. Returns ``True`` on ``OK``."""
    resp = client.query(
        f"Command&Type=Session&SubType=DeleteOperator&OperatorId={operator_id}"
    )
    return _require_ok(resp, f"delete operator {operator_id}")


# ─── roles (WX Session verbs) ───

def get_role(client: WXClient, role_id) -> dict[str, str]:
    """Fetch one role's page-permission fields by id."""
    raw = client.query(f"Command&Type=Session&SubType=GetRole&RoleId={role_id}")
    if raw.strip() in _EMPTY_REPLIES:
        raise WXError(f"no role with RoleId={role_id}")
    return parse_kv(raw)


def save_role(client: WXClient, role_id, flags: dict) -> bool:
    """Save a role's page-permission ``flags``. DESTRUCTIVE. ``True`` on ``OK``.

    ``flags`` is a ``{field: value}`` mapping of the role's page fields (as
    returned by :func:`get_role`); values are sent URL-encoded.
    """
    payload = f"Command&Type=Session&SubType=SaveRole&RoleId={role_id}"
    body = "&".join(f"{k}={quote(str(v), safe='')}" for k, v in flags.items())
    if body:
        payload += "&" + body
    return _require_ok(client.query(payload), f"save role {role_id}")


# ─── private helpers ───

def _require_ok(resp: str, what: str) -> bool:
    """Return ``True`` when the panel acknowledged with ``OK``, else raise."""
    if resp.strip().upper() == "OK":
        return True
    raise WXError(f"{what} failed: panel replied {resp!r}")


def _wire_bool(value) -> str:
    """Render a boolean the way the panel expects (``true``/``false``)."""
    if isinstance(value, str):
        return value
    return "true" if value else "false"


def _is_sha1_hex(s: str) -> bool:
    """True if ``s`` is a 40-character hexadecimal string (a SHA-1 digest)."""
    return len(s) == 40 and all(c in "0123456789abcdefABCDEF" for c in s)
