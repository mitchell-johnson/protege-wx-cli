"""Crypto primitives for the Protege WX web protocol.

Ported byte-for-byte from the controller's own JavaScript:
  - encrypt.js  → mcrypt / Rijndael-128 (== AES-128) CBC, PKCS7, and encryptAES
  - secure.js   → jsSHA (SHA-1) and the secureLogin() challenge/response
  - encryption.js (inside encrypt.js) → strToHex / xor(str,num)

Request wire format produced by encryptAES(payload, true):
    SESSID  ||  HEXUPPER( IV(16 random bytes) || AES128_CBC(PKCS7(payload)) )
where the AES key is the 16-ASCII-char WXKey and IV are 16 random bytes whose
values fall in the ASCII range 48..122 (matching the JS Math.floor(75*rand+48)).

Response wire format (decryptAES): HEX( IV(16) || AES128_CBC(PKCS7(plaintext)) )
— no SESSID prefix on the way back.
"""
from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

BLOCK = 16


# ───────── hashing / xor (secure.js + encryption.js) ─────────

def sha1_hex(s: str, *, upper: bool = False) -> str:
    """SHA-1 hex of a string, matching jsSHA(s, "TEXT").getHash("SHA-1","HEX").

    jsSHA "TEXT" with charSize 8 hashes each character's low byte
    (charCodeAt & 0xFF). For ASCII input (usernames, hex digests) that is
    identical to the raw bytes.
    """
    data = bytes((ord(ch) & 0xFF) for ch in s)
    h = hashlib.sha1(data).hexdigest()
    return h.upper() if upper else h


def xor_str_num(s: str, num: int) -> str:
    """Port of encryption.js `xor(a, c)`.

    XORs each UTF-8 byte of `s` against successive bytes of the 32-bit binary
    representation of `num`, cycling least-significant-byte first every 4 bytes.
    Returns uppercase hex (two hex chars per input byte).
    """
    data = s.encode("utf-8")
    bits = bin(int(num))[2:]
    if len(bits) < 32:                      # str_pad_left(32, "0", ...) — pad only
        bits = bits.zfill(32)
    b = len(bits)
    out = []
    for ch in data:
        b = (len(bits) - 8) if b == 0 else (b - 8)
        g = int(bits[b:b + 8], 2)
        out.append("%02X" % (ch ^ g))
    return "".join(out)


# ───────── PKCS7 (encryption.js addPKCS7 / removePKCS7) ─────────

def _pkcs7_pad(b: bytes) -> bytes:
    c = BLOCK if len(b) % BLOCK == 0 else BLOCK - (len(b) % BLOCK)
    return b + bytes([c]) * c


def _pkcs7_unpad(b: bytes) -> bytes:
    if not b:
        return b
    c = b[-1]
    if 0 < c <= BLOCK:
        return b[:-c]
    return b


# ───────── AES-128-CBC (mcrypt rijndael-128 / cbc) ─────────

def _random_iv() -> bytes:
    # JS: String.fromCharCode(Math.floor(75*Math.random()+48)) × 16  → bytes 48..122
    return bytes((os.urandom(1)[0] % 75) + 48 for _ in range(BLOCK))


def encrypt_query(payload: str, wxkey: str, sessid: str, *, iv: bytes | None = None) -> str:
    """Build the query-string body for an encrypted request (encryptAES, c=True)."""
    data = payload.encode("utf-8")
    if iv is None:
        iv = _random_iv()
    key = wxkey.encode("ascii")             # 16 chars → AES-128
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct = enc.update(_pkcs7_pad(data)) + enc.finalize()
    return sessid + (iv + ct).hex().upper()


def decrypt_response(hexstr: str, wxkey: str) -> str:
    """Reverse of decryptAES for an encrypted response body."""
    raw = bytes.fromhex(hexstr.strip())
    iv, ct = raw[:BLOCK], raw[BLOCK:]
    key = wxkey.encode("ascii")
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    pt = dec.update(ct) + dec.finalize()
    pt = pt.rstrip(b"\x00")                  # JS: .replace(/\x00+$/g, "")
    pt = _pkcs7_unpad(pt)
    return pt.decode("utf-8", errors="replace")


# ───────── login handshake maths (secure.js secureLogin) ─────────

def derive_login(user: str, password: str, seed0: int, seed1: int) -> tuple[str, str, str]:
    """Given the two server seeds, return (name_hash, password_hash, wxkey).

    - name_hash / password_hash are what CheckPassword expects (seed0).
    - wxkey is the AES-128 session key derived from CheckPassword's reply (seed1).
    The raw password is used only to compute SHA-1(password); it is never sent.
    """
    d = sha1_hex(password)                                   # SHA1(pw), lowercase hex
    name_hash = sha1_hex(xor_str_num(user.lower(), seed0 + 1), upper=True)
    password_hash = sha1_hex(xor_str_num(d, seed0), upper=True)
    wxkey = sha1_hex(xor_str_num(d, seed1), upper=True)[:16]
    return name_hash, password_hash, wxkey


def name_and_password_hash(user: str, password_sha1: str, seed0: int) -> tuple[str, str]:
    """CheckPassword args from SHA1(password) alone (no raw password needed)."""
    name_hash = sha1_hex(xor_str_num(user.lower(), seed0 + 1), upper=True)
    password_hash = sha1_hex(xor_str_num(password_sha1, seed0), upper=True)
    return name_hash, password_hash


def wxkey_from_seed(password_sha1: str, seed1: int) -> str:
    """Derive the 16-char AES key from SHA1(password) and CheckPassword's reply."""
    return sha1_hex(xor_str_num(password_sha1, seed1), upper=True)[:16]
