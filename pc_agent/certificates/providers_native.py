"""Fixed read-only CAPI operations, in the account that owns the store."""
from __future__ import annotations

import ctypes as c
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import os
from pathlib import Path

from endpoint_contracts.certificates import CertificateEntry, MAX_ENTRIES

CSP_LIBRARY = Path("/opt/cprocsp/lib/amd64/libcapi20.so.4")
_STORE_PROV_SYSTEM_A = 9
_CURRENT_USER = 0x00010000
_LOCAL_MACHINE = 0x00020000
_OPEN_EXISTING = 0x4000
_READ_ONLY = 0x8000
_NOT_FOUND = 0x80092004
_FILETIME_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)


# Only the fixed public prefix through NotAfter is needed. CSP uses 32-bit
# DWORDs even on LP64, so do not use c_ulong or c_long for them.
class _Blob(c.Structure):
    _fields_ = [("size", c.c_uint32), ("data", c.c_void_p)]


class _Algorithm(c.Structure):
    _fields_ = [("oid", c.c_char_p), ("parameters", _Blob)]


class _FileTime(c.Structure):
    _fields_ = [("low", c.c_uint32), ("high", c.c_uint32)]

    def utc(self) -> str:
        value = _FILETIME_EPOCH + timedelta(microseconds=((self.high << 32) + self.low) // 10)
        return value.isoformat().replace("+00:00", "Z")


class _Info(c.Structure):
    _fields_ = [
        ("version", c.c_uint32), ("serial", _Blob), ("signature", _Algorithm),
        ("_issuer", _Blob), ("start", _FileTime), ("end", _FileTime),
    ]


class _Context(c.Structure):
    _fields_ = [
        ("encoding", c.c_uint32), ("encoded", c.c_void_p), ("size", c.c_uint32),
        ("info", c.POINTER(_Info)), ("store", c.c_void_p),
    ]


def _entry(context: _Context) -> dict:
    if not context.encoded or not 1 <= context.size <= 1024 * 1024 or not context.info:
        raise ValueError("invalid certificate context")
    info = context.info.contents
    if not info.serial.data or not 1 <= info.serial.size <= 65 or not info.signature.oid:
        raise ValueError("invalid certificate header")
    serial = int.from_bytes(c.string_at(info.serial.data, info.serial.size), "little", signed=True)
    if not 0 < serial < 2**512:
        raise ValueError("invalid serial")
    return CertificateEntry(
        fingerprint_sha256=sha256(c.string_at(context.encoded, context.size)).hexdigest(),
        serial_hex=f"{serial:X}", subject_display=None, issuer_display=None,
        not_before=info.start.utc(), not_after=info.end.utc(),
        signature_algorithm_oid=info.signature.oid.decode("ascii"),
    ).model_dump(mode="json")


def _windows_last_error() -> int:
    # ctypes exposes signed C long values. Restore the DWORD before comparing
    # high-bit CryptoAPI results such as CRYPT_E_NOT_FOUND at end of store.
    return c.c_uint32(c.get_last_error()).value


def _bind():
    if os.name == "nt":
        api = c.WinDLL("crypt32.dll", use_last_error=True, winmode=0x800)  # System32
        last_error = _windows_last_error
    else:
        api = c.CDLL(str(CSP_LIBRARY))
        last_error = api.GetLastError
        last_error.argtypes = []
        last_error.restype = c.c_uint32
    api.CertOpenStore.argtypes = [c.c_void_p, c.c_uint32, c.c_void_p, c.c_uint32, c.c_char_p]
    api.CertOpenStore.restype = c.c_void_p
    api.CertEnumCertificatesInStore.argtypes = [c.c_void_p, c.POINTER(_Context)]
    api.CertEnumCertificatesInStore.restype = c.POINTER(_Context)
    api.CertFreeCertificateContext.argtypes = [c.POINTER(_Context)]
    api.CertFreeCertificateContext.restype = c.c_int
    api.CertCloseStore.argtypes = [c.c_void_p, c.c_uint32]
    api.CertCloseStore.restype = c.c_int
    return api, last_error


def _failure(code: int) -> tuple:
    if code in {0x80090022, 0x80090036, 0x8010006E, 1223}:  # silent context / user cancelled
        return "unavailable", "interaction_required", []
    if code in {5, 0x80070005}:
        return "unavailable", "access_denied", []
    return "failed", "incomplete", []


def read_store(*, machine: bool) -> tuple:
    if os.name != "nt" and (machine or os.getuid() == 0 or os.getuid() != os.geteuid()):
        return "unavailable", "access_denied", []
    try:
        api, last_error = _bind()
    except (OSError, AttributeError):
        return "unsupported", "provider_missing", []
    flags = _OPEN_EXISTING | _READ_ONLY | (_LOCAL_MACHINE if machine else _CURRENT_USER)
    store = api.CertOpenStore(_STORE_PROV_SYSTEM_A, 0, None, flags, b"MY")
    if not store:
        return _failure(last_error())
    return _enumerate(api, store, last_error)


def _enumerate(api, store, last_error):
    rows = {}
    current = None
    try:
        for _ in range(MAX_ENTRIES * 4 + 1):
            # Enumeration consumes the previous context, including on failure.
            current = api.CertEnumCertificatesInStore(store, current)
            if not current:
                code = last_error()
                if code != _NOT_FOUND:
                    return _failure(code)
                return "complete", None, list(rows.values())
            entry = _entry(current.contents)
            rows[entry["fingerprint_sha256"]] = entry
            if len(rows) > MAX_ENTRIES:
                break
        return "failed", "limit_exceeded", []
    except (ValueError, TypeError, OverflowError):
        return "failed", "invalid_data", []
    finally:
        if current:
            api.CertFreeCertificateContext(current)
        api.CertCloseStore(store, 0)
