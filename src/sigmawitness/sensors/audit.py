"""Kernel-audit collector over netlink (Linux, root) - the auditd sensor design.

Registers as the audit daemon, raises the backlog limit, installs
``-a always,exit -F arch=b64 -S execve,execveat`` and writes every
``SYSCALL``/``EXECVE``/``CWD``/``PATH``/``PROCTITLE`` record verbatim (one JSON
object per record, with its timestamp and serial). These are the records
auditd writes to ``audit.log``; ``sigmawitness.sensors.normalize`` joins them
by serial into process-creation events. The previous audit settings are
restored on exit.
"""

from __future__ import annotations

import json
import os
import re
import signal
import socket
import struct
import time
from pathlib import Path

NETLINK_AUDIT = 9
AUDIT_GET, AUDIT_SET = 1000, 1001
AUDIT_ADD_RULE, AUDIT_DEL_RULE = 1011, 1012
RECORD_TYPES = {1300: "SYSCALL", 1302: "PATH", 1307: "CWD", 1309: "EXECVE", 1327: "PROCTITLE"}
AUDIT_STATUS_ENABLED, AUDIT_STATUS_PID, AUDIT_STATUS_BACKLOG_LIMIT = 0x1, 0x4, 0x10
AUDIT_FILTER_EXIT, AUDIT_ALWAYS = 0x04, 2
AUDIT_ARCH, AUDIT_EQUAL = 11, 0x40000000
ARCH = {"x86_64": (0xC000003E, (59, 322)), "aarch64": (0xC00000B7, (221, 281))}
NLM_F_REQUEST, NLM_F_ACK = 0x1, 0x4
NLMSG_ERROR = 2
HDR = struct.Struct("<IHHII")
STATUS = struct.Struct("<10I")
AUDIT_TS = re.compile(r"audit\((\d+\.\d+):(\d+)\):\s*(.*)", re.S)


def exec_rule() -> bytes:
    """``struct audit_rule_data`` for: always, exit, arch=b64, -S execve,execveat."""
    arch, syscalls = ARCH[os.uname().machine]
    mask = [0] * 64
    for nr in syscalls:
        mask[nr // 32] |= 1 << (nr % 32)
    fields, values, flags = [0] * 64, [0] * 64, [0] * 64
    fields[0], values[0], flags[0] = AUDIT_ARCH, arch, AUDIT_EQUAL
    return struct.pack("<III64I64I64I64II", AUDIT_FILTER_EXIT, AUDIT_ALWAYS, 1, *mask, *fields, *values,
                       *flags, 0)


class AuditControl:
    def __init__(self):
        self.sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, NETLINK_AUDIT)
        self.sock.bind((0, 0))
        self.seq = 0

    def _send(self, typ: int, payload: bytes, ack: bool = True) -> None:
        self.seq += 1
        flags = NLM_F_REQUEST | (NLM_F_ACK if ack else 0)
        self.sock.send(HDR.pack(HDR.size + len(payload), typ, flags, self.seq, 0) + payload)
        if ack:
            self._wait(lambda typ_, seq: typ_ == NLMSG_ERROR and seq == self.seq, check_error=True)

    def _wait(self, pred, check_error: bool = False) -> bytes:
        self.sock.settimeout(2.0)
        try:
            while True:
                data = self.sock.recv(65536)
                off = 0
                while off + HDR.size <= len(data):
                    ln, typ, _f, seq, _p = HDR.unpack_from(data, off)
                    if pred(typ, seq):
                        if check_error:
                            err, = struct.unpack_from("<i", data, off + HDR.size)
                            if err < 0 and -err not in (17,):        # EEXIST: rule already present
                                raise OSError(-err, os.strerror(-err))
                        return data[off + HDR.size:off + max(ln, HDR.size)]
                    off += (ln + 3) & ~3
        finally:
            self.sock.settimeout(None)

    def status(self) -> tuple:
        self._send(AUDIT_GET, b"", ack=False)
        body = self._wait(lambda typ, seq: typ == AUDIT_GET and seq == self.seq)
        return STATUS.unpack_from(body.ljust(STATUS.size, b"\0"), 0)

    def set_status(self, mask: int, enabled: int = 0, pid: int = 0, backlog_limit: int = 0) -> None:
        self._send(AUDIT_SET, STATUS.pack(mask, enabled, 0, pid, 0, backlog_limit, 0, 0, 0, 0))

    def add_exec_rule(self) -> None:
        self._send(AUDIT_ADD_RULE, exec_rule())

    def delete_exec_rule(self) -> None:
        try:
            self._send(AUDIT_DEL_RULE, exec_rule())
        except OSError as exc:
            if exc.errno != 2:
                raise

    def close(self) -> None:
        self.sock.close()


def run(out_path: str | Path, duration: float | None = None, ready_path: str | Path | None = None) -> int:
    """Collect until SIGTERM/SIGINT or ``duration``; restore audit settings on exit."""
    ctl = AuditControl()
    old = ctl.status()                     # (mask, enabled, failure, pid, rate, backlog_limit, ...)
    ctl.set_status(AUDIT_STATUS_ENABLED | AUDIT_STATUS_PID | AUDIT_STATUS_BACKLOG_LIMIT, enabled=1,
                   pid=os.getpid(), backlog_limit=max(old[5], 16384))
    ctl.add_exec_rule()
    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))
    signal.signal(signal.SIGINT, lambda *_: stop.update(flag=True))
    if ready_path:
        Path(ready_path).write_text("ready\n")
    end = time.time() + duration if duration else None
    n = 0
    ctl.sock.settimeout(0.05)
    with open(out_path, "w", encoding="utf-8", buffering=1 << 16) as fh:
        idle = 0
        while end is None or time.time() < end:
            try:
                data = ctl.sock.recv(1 << 20)
            except (TimeoutError, InterruptedError):
                idle += 1
                if stop["flag"] and idle > 4:       # drained
                    break
                continue
            idle = 0
            if len(data) < HDR.size:
                continue
            # kauditd sends one record per datagram; its nlmsg_len excludes the header
            _ln, typ, _f, _s, _p = HDR.unpack_from(data, 0)
            name = RECORD_TYPES.get(typ)
            if not name:
                continue
            m = AUDIT_TS.match(data[HDR.size:].decode(errors="surrogateescape").rstrip("\0"))
            if m:
                fh.write(json.dumps({"type": name, "ts": float(m.group(1)), "serial": int(m.group(2)),
                                     "body": m.group(3).strip()}) + "\n")
                n += 1
    ctl.sock.settimeout(None)
    ctl.delete_exec_rule()
    ctl.set_status(AUDIT_STATUS_ENABLED | AUDIT_STATUS_PID | AUDIT_STATUS_BACKLOG_LIMIT, enabled=old[1],
                   pid=0, backlog_limit=old[5] or 64)
    ctl.close()
    return n
