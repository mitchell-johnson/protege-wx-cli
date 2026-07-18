"""Synchronous client for the Protege WX web-programming endpoint.

All traffic is HTTP GET to /PRT_CTRL_DIN_ISAPI.dll with the (encrypted) command
as the query string, exactly as the controller's own web UI does it.
"""
from __future__ import annotations

import logging
import secrets
import urllib.error
import urllib.request
from urllib.parse import quote

from . import crypto

log = logging.getLogger(__name__)

ENDPOINT = "PRT_CTRL_DIN_ISAPI.dll"


class WXError(Exception):
    pass


class AuthError(WXError):
    """CheckPassword rejected the credentials (optionally with a lockout)."""

    def __init__(self, raw: str, lockout_seconds: int | None = None):
        self.raw = raw
        self.lockout_seconds = lockout_seconds
        msg = "login rejected (invalid username/password)"
        if lockout_seconds:
            msg += f"; locked out for {lockout_seconds}s"
        super().__init__(msg)


class SessionError(WXError):
    """The controller reported the session invalid; re-login required."""


class WXClient:
    """One logged-in session to a Protege WX controller.

    The raw password is consumed at construction to compute SHA-1(password) and
    is then dropped — only the digest is retained, and even that never leaves
    the machine (the login is a challenge/response).
    """

    def __init__(self, host: str, user: str, password: str, *, timeout: float = 10.0):
        self.host = host
        self.user = user
        self._pw_sha1 = crypto.sha1_hex(password)   # keep only the digest
        self.timeout = timeout
        self.sessid: str | None = None
        self.wxkey: str | None = None

    # ─── low-level transport ───

    def _get(self, query: str) -> str:
        url = f"http://{self.host}/{ENDPOINT}?{query}"
        headers = {"User-Agent": "wxcli", "Accept": "text/plain"}
        if self.sessid:
            headers["Cookie"] = f"SESSID={self.sessid}"
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.read().decode("latin-1").strip()
        except urllib.error.URLError as exc:
            raise WXError(f"HTTP request to {self.host} failed: {exc}") from exc

    # ─── login handshake (secureLogin) ───

    def login(self) -> None:
        self.sessid = "".join(secrets.choice("0123456789ABCDEF") for _ in range(32))

        init = self._get(
            f"Command&Type=Session&SubType=InitSession&SessionID={self.sessid}"
        )
        if init.upper().startswith("FAIL") or not _looks_numeric(init):
            raise WXError(f"InitSession failed: {init!r}")
        seed0 = int(init)

        name_hash, pw_hash = crypto.name_and_password_hash(self.user, self._pw_sha1, seed0)
        resp = self._get(
            "Command&Type=Session&SubType=CheckPassword"
            f"&Name={name_hash}&Password={pw_hash}&SessionID={self.sessid}"
        )
        if resp.upper().startswith("FAIL"):
            lockout = None
            parts = resp.split(":", 1)
            if len(parts) == 2 and parts[1].strip().isdigit():
                secs = int(parts[1].strip())
                lockout = secs if secs > 0 else None
            raise AuthError(resp, lockout)
        if not _looks_numeric(resp):
            raise WXError(f"CheckPassword returned unexpected data: {resp!r}")
        seed1 = int(resp)

        self.wxkey = crypto.wxkey_from_seed(self._pw_sha1, seed1)
        log.info("logged in to %s as %s", self.host, self.user)

    @property
    def logged_in(self) -> bool:
        return bool(self.wxkey and self.sessid)

    # ─── encrypted command channel ───

    def query(self, payload: str) -> str:
        """Send an encrypted command/request payload; return decrypted response.

        `payload` is the raw command string, e.g.
        "Request&Type=System&SubType=LicenceLimits" — the "&Sequence=" suffix
        (empty, as this firmware's requestSequenceNumber supplies "") is added
        automatically, matching runDeferredQuery.
        """
        if not self.logged_in:
            raise SessionError("not logged in")
        q = crypto.encrypt_query(payload + "&Sequence=", self.wxkey, self.sessid)
        resp = self._get(q)
        if resp.startswith("<invalid session>"):
            self.wxkey = None
            raise SessionError(resp)
        if resp == "" or resp.upper() == "FAIL":
            return resp
        try:
            return crypto.decrypt_response(resp, self.wxkey)
        except ValueError as exc:
            raise WXError(f"could not decrypt response ({exc}); raw={resp[:80]!r}") from exc

    def query_plain(self, payload: str) -> str:
        """Send a command WITHOUT AES encryption and return the raw plaintext reply.

        A few commands are handled by the panel unencrypted even after login —
        notably `ServerTime` (the web UI sends it with encryption off). The
        SESSID cookie still identifies the session. No `&Sequence=` is appended.
        """
        if not self.sessid:
            raise SessionError("no session")
        resp = self._get(payload)
        if resp.startswith("<invalid session>"):
            self.wxkey = None
            raise SessionError(resp)
        return resp

    def logout(self) -> None:
        if self.logged_in:
            try:
                self.query("Command&Type=Session&SubType=CloseSession")
            except WXError:
                pass
        self.wxkey = None
        self.sessid = None

    # ─── generic record CRUD (list / detail / submit) ───

    def list_records(self, table: str, search: str = "") -> dict[str, str]:
        """List records of a table: {RecId: Name}. (Request&Type=List)"""
        raw = self.query(f"Request&Type=List&SubType={table}&str={quote(search, safe='')}")
        if raw in ("", "<no response>"):
            return {}
        return parse_kv(raw)

    def get_record(self, table: str, recid) -> dict[str, str]:
        """Fetch one record's full field set. (Request&Type=Detail)"""
        raw = self.query(f"Request&Type=Detail&SubType={table}&RecId={recid}")
        if raw == "<no response>":
            raise WXError(f"no record {recid} in {table}")
        return parse_kv(raw)

    def submit_record(self, table: str, recid, fields: dict, *, action: str = "update") -> str:
        """Write a full field set back. (Command&Type=Submit) Returns raw reply.

        Mirrors the web UI's bulk-save path, which resubmits every field of the
        record. Values are URL-encoded (as the UI's encodeURIComponent does)
        so spaces/specials survive; the panel URL-decodes after decrypting.
        """
        body = "&".join(f"{k}={quote(str(v), safe='')}" for k, v in fields.items())
        payload = (f"Command&Type=Submit&SubType={table}&{body}"
                   f"&action={action}&RecId={recid}")
        return self.query(payload).strip()

    def update_fields(self, table: str, recid, changes: dict) -> str:
        """Read-modify-write: apply `changes` to the current record, submit all.

        Raises WXError unless the panel replies "OK".
        """
        rec = self.get_record(table, recid)
        rec.update({k: ("" if v is None else str(v)) for k, v in changes.items()})
        resp = self.submit_record(table, recid, rec, action="update")
        if resp != "OK":
            raise WXError(f"save to {table} RecId={recid} failed: {resp!r}")
        return resp

    def create_record(self, table: str, fields: dict) -> str:
        """Insert a new record (Command&Type=Submit with action=insert, empty RecId)."""
        return self.submit_record(table, "", fields, action="insert")

    def delete_record(self, table: str, recid) -> str:
        """Delete a record. (Command&Type=Delete) Raises unless the panel replies OK."""
        resp = self.query(f"Command&Type=Delete&SubType={table}&RecId={recid}")
        if resp != "OK":
            raise WXError(f"delete {table} RecId={recid} failed: {resp!r}")
        return resp


def parse_kv(s: str) -> dict[str, str]:
    """Parse the panel's `key=value&key=value` reply (convertToObject)."""
    out: dict[str, str] = {}
    for part in s.split("&"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k] = v
    return out


def _looks_numeric(s: str) -> bool:
    s = s.strip()
    return bool(s) and s.lstrip("-").isdigit()
