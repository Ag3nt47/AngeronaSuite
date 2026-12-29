"""Portable seams for modeled service tests, never installed on Windows.

Each import is scoped to one pytest case. Unmodeled calls fail immediately.
File reads use real, disposable POSIX descriptors. POSIX cannot exercise
Windows share-mode enforcement or the authenticated named-pipe transport.
"""
from __future__ import annotations

import os
from pathlib import Path
import stat
import sys
from types import SimpleNamespace

import pytest


def _unexpected(*_args, **_kwargs):
    pytest.fail("An inert service test reached an unmodeled native operation")


def _module(monkeypatch, name, **members):
    monkeypatch.setitem(sys.modules, name, SimpleNamespace(**members))


class _WinError(OSError):
    def __init__(self, code, operation, message):
        super().__init__(code, operation, message)
        self.winerror = code


def pipe_operations(monkeypatch):
    if os.name == "nt":
        return
    _module(monkeypatch, "pywintypes", OVERLAPPED=_unexpected, error=_WinError)
    _module(monkeypatch, "win32event", CreateEvent=_unexpected)
    _module(monkeypatch, "win32file", GetOverlappedResult=_unexpected,
            AllocateReadBuffer=_unexpected, ReadFile=_unexpected, WriteFile=_unexpected)
    _module(monkeypatch, "win32pipe", ConnectNamedPipe=_unexpected)


def _sid_parts(value):
    tag, revision, authority, *parts = value.split("-")
    if tag != "S" or revision != "1" or not parts:
        raise ValueError("Invalid fixture SID")
    return tuple(map(int, (revision, authority, *parts)))


def token_operations(monkeypatch):
    if os.name == "nt":
        return
    _module(monkeypatch, "win32security",
            ConvertStringSidToSid=_sid_parts,
            ConvertSidToStringSid=lambda parts: "S-" + "-".join(map(str, parts)),
            TokenUser=1, TokenGroups=2, TokenStatistics=10, TokenRestrictedSids=11,
            OpenThreadToken=_unexpected, OpenProcessToken=_unexpected, GetTokenInformation=_unexpected)
    _module(monkeypatch, "win32api", GetCurrentThread=object, GetCurrentProcess=object, OpenProcess=_unexpected)


def peer_operations(monkeypatch):
    if os.name == "nt":
        return
    token_operations(monkeypatch)
    _module(monkeypatch, "win32event", WaitForSingleObject=_unexpected)
    _module(monkeypatch, "win32pipe", GetNamedPipeClientProcessId=_unexpected, CreateNamedPipe=_unexpected)
    _module(monkeypatch, "win32process", GetProcessTimes=_unexpected)
    _module(monkeypatch, "win32file", FILE_FLAG_OVERLAPPED=0x40000000)


def service_operations(monkeypatch):
    if os.name == "nt":
        return
    token_operations(monkeypatch)
    _module(monkeypatch, "win32service", OpenSCManager=_unexpected,
            OpenService=_unexpected, CloseServiceHandle=_unexpected)


class _Artifact:
    def __init__(self, path):
        self.fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)

    def Close(self):
        os.close(self.fd)

    def identity(self):
        info = os.fstat(self.fd)
        return info.st_dev, info.st_ino

    def metadata(self):
        info = os.fstat(self.fd)
        if not stat.S_ISREG(info.st_mode):
            raise PermissionError("Fixture artifact must be a regular file")
        return (0, info.st_ctime_ns, info.st_atime_ns, info.st_mtime_ns, info.st_dev,
                info.st_size >> 32, info.st_size & 0xffffffff, info.st_nlink, 0, info.st_ino)


def artifact_operations(monkeypatch, tmp_path):
    if os.name == "nt":
        return
    from angerona.core.driver_policy_service import ProtectedArtifactReader

    def create(path, access, share, security, disposition, flags, template):
        assert Path(path).resolve().is_relative_to(tmp_path.resolve())
        assert access in {0x80000000, 0x80}
        assert (share, security, disposition, flags, template) == (1, None, 3, 0x00200000, None)
        return _Artifact(path)

    _module(monkeypatch, "win32file", CreateFile=create, GetFileInformationByHandle=_Artifact.metadata,
            ReadFile=lambda handle, count: (0, os.read(handle.fd, count)))
    monkeypatch.setattr(ProtectedArtifactReader, "_identity", staticmethod(_Artifact.identity))
