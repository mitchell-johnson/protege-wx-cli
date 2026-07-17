"""Offline correctness tests for the WX crypto port.

These pin the Python implementation against the behaviour of the panel's
encrypt.js / secure.js. They need no network — they verify the maths and the
AES round-trip. Fixtures use obviously-fake credentials.
"""
import hashlib

import pytest

pytest.importorskip("cryptography")

from wxweb import crypto

TEST_USER = "operator"
TEST_PASSWORD = "example-password"


# ───────── SHA-1 (jsSHA TEXT) ─────────

def test_sha1_hex_matches_hashlib_for_ascii():
    assert crypto.sha1_hex(TEST_PASSWORD) == hashlib.sha1(TEST_PASSWORD.encode()).hexdigest()


def test_sha1_hex_upper():
    assert crypto.sha1_hex(TEST_USER, upper=True) == hashlib.sha1(TEST_USER.encode()).hexdigest().upper()


# ───────── xor(str, num) — hand-computed reference ─────────

def test_xor_single_char_lsb_first():
    # num=1 → 32-bit binary ...00000001; first byte consumed is bits[24:32]="00000001"=1.
    # 'A'=0x41 ^ 1 = 0x40 → "40"
    assert crypto.xor_str_num("A", 1) == "40"


def test_xor_cycles_four_bytes_then_wraps():
    # num = 0x01020304 → bytes consumed in order 04,03,02,01 then wraps to 04...
    # input 5 bytes 0x10 each:
    #  0x10^0x04=0x14, 0x10^0x03=0x13, 0x10^0x02=0x12, 0x10^0x01=0x11, wrap 0x10^0x04=0x14
    assert crypto.xor_str_num("\x10\x10\x10\x10\x10", 0x01020304) == "1413121114"


def test_xor_zero_leaves_bytes_unchanged():
    assert crypto.xor_str_num("AB", 0) == "4142"


# ───────── AES-128-CBC request/response round-trip ─────────

def test_encrypt_query_prefixes_sessid_and_is_hex():
    key = "0123456789ABCDEF"          # 16 ASCII chars → AES-128
    sessid = "A" * 32
    iv = bytes(range(48, 64))          # fixed IV in the JS 48..122 range
    q = crypto.encrypt_query("Command&Type=Session&SubType=ServerTime", key, sessid, iv=iv)
    assert q.startswith(sessid)
    body = q[len(sessid):]
    assert len(body) >= 64
    int(body, 16)                      # is valid hex


def test_response_roundtrip():
    """decrypt_response must invert the exact bytes encrypt_query emits."""
    key = "FEDCBA9876543210"
    sessid = "B" * 32
    iv = bytes(range(50, 66))
    payload = "Request&Type=System&SubType=LicenceLimits&Sequence="
    q = crypto.encrypt_query(payload, key, sessid, iv=iv)
    body = q[len(sessid):]             # a response has no SESSID prefix
    assert crypto.decrypt_response(body, key) == payload


def test_pkcs7_full_block_when_aligned():
    padded = crypto._pkcs7_pad(b"0123456789ABCDEF")
    assert len(padded) == 32
    assert padded[16:] == bytes([16]) * 16
    assert crypto._pkcs7_unpad(padded) == b"0123456789ABCDEF"


# ───────── WXKey derivation shape ─────────

def test_wxkey_is_16_uppercase_hex_chars():
    key = crypto.wxkey_from_seed(crypto.sha1_hex(TEST_PASSWORD), 123456789)
    assert len(key) == 16
    assert all(c in "0123456789ABCDEF" for c in key)


def test_derive_login_consistency():
    name, pw, wxkey = crypto.derive_login(TEST_USER, TEST_PASSWORD, 111111, 222222)
    name2, pw2 = crypto.name_and_password_hash(TEST_USER, crypto.sha1_hex(TEST_PASSWORD), 111111)
    wxkey2 = crypto.wxkey_from_seed(crypto.sha1_hex(TEST_PASSWORD), 222222)
    assert (name, pw, wxkey) == (name2, pw2, wxkey2)
