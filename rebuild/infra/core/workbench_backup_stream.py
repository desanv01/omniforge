"""Versioned, bounded backup frames. A fresh key is used for exactly one file."""
import ctypes
from ctypes import wintypes
from hashlib import sha256
import os
import secrets
import struct

from infra.core.install_profile import need

MAGIC = b"OmniForge-Workbench-Backup-v1\n"
OFFLINE_MAGIC = b"OmniForge-Separate-Recovery-v1\n"
CHUNK = 1 << 20
LIMIT = 16 << 30
_U32 = struct.Struct(">I")


class _Blob(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("data", ctypes.c_void_p)]


def _dpapi(data, protect):
    """Current Windows user only. No prompt or machine-wide fallback."""
    need(os.name == "nt" and 0 < len(data) <= 65536, "protection_unavailable")
    crypt = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    call = crypt.CryptProtectData if protect else crypt.CryptUnprotectData
    ptr = ctypes.POINTER(_Blob)
    call.argtypes = [ptr, ctypes.c_void_p, ptr, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ptr]
    call.restype = wintypes.BOOL
    buf = ctypes.create_string_buffer(data)
    source = _Blob(len(data), ctypes.addressof(buf))
    result = _Blob()
    try:
        need(call(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(result))
             and 0 < result.size <= 65536, "protection_unavailable")
        return ctypes.string_at(result.data, result.size)
    finally:
        ctypes.memset(ctypes.addressof(buf), 0, len(data))
        if result.data:
            ctypes.memset(result.data, 0, result.size)
            kernel.LocalFree(result.data)


def protect(data):
    return _dpapi(data, True)


def unprotect(data):
    return _dpapi(data, False)


class Frames:
    def __init__(self, file, *, writing, recovery_key=None):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap
        if recovery_key is not None:
            need(type(recovery_key) is bytes and len(recovery_key) == 32, "invalid_recovery_material")
        magic = MAGIC if recovery_key is None else OFFLINE_MAGIC
        self.file = file
        self.fingerprint = sha256()
        self.index = self.size = 0
        if writing:
            key = secrets.token_bytes(32)
            wrapped = (protect(MAGIC + key) if recovery_key is None
                       else aes_key_wrap(recovery_key, key))
            self._write(magic + _U32.pack(len(wrapped)) + wrapped)
        else:
            need(self._read(len(magic)) == magic, "unsupported_backup")
            length, = _U32.unpack(self._read(4))
            need(0 < length <= 65536, "invalid_backup")
            if recovery_key is None:
                opened = unprotect(self._read(length))
                need(opened.startswith(MAGIC) and len(opened) == len(MAGIC) + 32, "invalid_key")
                key = opened[len(MAGIC):]
            else:
                need(length == 40, "invalid_key")
                key = aes_key_unwrap(recovery_key, self._read(length))
        self.aad = self.fingerprint.digest()
        self.cipher = AESGCM(key)

    def _read(self, length):
        self.size += length
        need(self.size <= LIMIT, "backup_limit")
        raw = self.file.read(length)
        need(len(raw) == length, "incomplete_backup")
        self.fingerprint.update(raw)
        return raw

    def _write(self, data):
        self.size += len(data)
        need(self.size <= LIMIT and self.file.write(data) == len(data), "backup_limit")
        self.fingerprint.update(data)

    def _nonce(self):
        self.index += 1
        need(self.index <= 1 << 24, "backup_limit")
        return self.index.to_bytes(12, "big")

    def put(self, chunk):
        need(len(chunk) <= CHUNK, "backup_limit")
        data = self.cipher.encrypt(self._nonce(), chunk, self.aad)
        self._write(_U32.pack(len(data)) + data)

    def take(self):
        length, = _U32.unpack(self._read(4))
        need(16 <= length <= CHUNK + 16, "invalid_backup")
        return self.cipher.decrypt(self._nonce(), self._read(length), self.aad)

    def section(self):
        while chunk := self.take():
            yield chunk

    def finish(self, expected):
        need(self.take() == b"complete" and not self.file.read(1)
             and self.fingerprint.hexdigest() == expected, "invalid_backup")
