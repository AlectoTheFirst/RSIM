"""Fixture for the local lock and independently witnessed writer fence.

Callers must obtain the stamp from the host supervisor and the current tuple
from the independent authority. No timestamp or lock file elects a successor.
"""
from __future__ import annotations

import fcntl
import os
import stat
from contextlib import contextmanager
from dataclasses import dataclass

from preflight import Refused, canonical, need


@dataclass(frozen=True)
class Writer:
    site: str
    primary: str
    boot: str
    role: str
    instance: str
    epoch: int


@dataclass(frozen=True)
class Stamp:
    holder: Writer
    started_ms: int
    expires_ms: int
    prior_isolated: bool
    watchdog_armed: bool
    sole_attachment: bool
    egress_policy: str


def check_writer(expected: Writer, policy: str, current: Stamp, now_ms: int):
    need(expected == current.holder and expected.epoch > 0, "writer identity")
    need(expected.role in {"collector", "rotation", "prune", "demo-seed", "restore", "converter"},
         "writer role")
    need(0 <= current.started_ms <= now_ms < current.expires_ms <= current.started_ms + 60_000,
         "writer deadline")
    need(current.prior_isolated is True, "previous writer")
    need(current.watchdog_armed is True, "independent watchdog")
    need(current.sole_attachment is True, "exclusive attachment")
    need(policy and policy == current.egress_policy, "egress policy")


@contextmanager
def locked(path, expected_inode, expected, policy, observe, boottime_ms):
    """Use one pre-existing inode on local storage through every projection."""
    canonical(path)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Refused("writer busy") from None
        failed = False

        def check():
            nonlocal failed
            need(not failed, "writer retired")
            failed = True
            meta = os.fstat(fd)
            need(stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1 and
                 stat.S_IMODE(meta.st_mode) == 0o440, "lock permissions")
            need((meta.st_dev, meta.st_ino) == expected_inode and
                 os.path.samestat(meta, canonical(path)), "lock identity")
            check_writer(expected, policy, observe(), boottime_ms())
            failed = False

        check()
        yield check
    finally:
        os.close(fd)
