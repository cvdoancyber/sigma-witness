"""The execwit eBPF sensor: load, attach, decode records, enrich from /proc.

Raw records (JSON lines) keep everything the three eBPF sensor designs need;
``sigmawitness.sensors.normalize`` turns them into Sigma events offline:

* ``args``  - execve()/execveat() entry: filename and argv copied in the kernel,
              once per hook (``hook``: ``tp`` = syscalls:sys_enter_execve[at],
              ``raw`` = raw_syscalls:sys_enter),
* ``exec``  - sched_process_exec: pid, old pid, uid, comm, kernel filename, plus
              a ``/proc`` snapshot taken by user space as soon as the record is
              read (the design most user-space agents use),
* ``fork``  - sched_process_fork: parent tgid -> child pid.
"""

from __future__ import annotations

import json
import os
import signal
import struct
import time
from pathlib import Path

from .bpfload import BpfObject, enable_run_stats, tracepoint_field_offset

MAX_ARGS, ARG_LEN, FNAME_LEN = 32, 256, 256
HDR = struct.Struct("<HHIIIQ")
REC_ARGS, REC_EXEC, REC_FORK = 1, 2, 3
ARGS_MORE, ARGS_RAW = 1, 2
COUNTERS = ("args_tp", "args_tp_lost", "args_raw", "args_raw_lost", "exec", "exec_lost", "fork", "fork_lost",
            "fname_fault", "argv_fault")
DEFAULT_OBJECT = Path(__file__).resolve().parents[3] / "sensors" / "linux-ebpf" / "execwit.bpf.o"


def _cstr(b: bytes) -> str:
    return b.split(b"\0", 1)[0].decode(errors="surrogateescape")


def decode(raw: bytes, boot_offset: float) -> dict | None:
    typ, cpu, pid, tgid, aux, ts = HDR.unpack_from(raw, 0)
    rec = {"pid": pid, "tgid": tgid, "cpu": cpu, "ts": round(boot_offset + ts / 1e9, 6)}
    off = HDR.size
    if typ == REC_ARGS:
        nargs, arg_len = struct.unpack_from("<II", raw, off)
        lens = list(struct.unpack_from(f"<{MAX_ARGS}I", raw, off + 8))
        base = off + 8 + 4 * MAX_ARGS
        fname = _cstr(raw[base:base + FNAME_LEN])
        abase = base + FNAME_LEN
        args = [_cstr(raw[abase + i * ARG_LEN:abase + (i + 1) * ARG_LEN]) for i in range(min(nargs, MAX_ARGS))]
        return rec | {"type": "args", "hook": "raw" if aux & ARGS_RAW else "tp", "fname": fname, "args": args,
                      "lens": lens[:len(args)], "arg_len": arg_len, "more": bool(aux & ARGS_MORE)}
    if typ == REC_EXEC:
        uid, gid = struct.unpack_from("<II", raw, off)
        comm = _cstr(raw[off + 8:off + 24])
        fname = _cstr(raw[off + 24:off + 24 + FNAME_LEN])
        return rec | {"type": "exec", "old_pid": aux, "uid": uid, "gid": gid, "comm": comm, "fname": fname}
    if typ == REC_FORK:
        return rec | {"type": "fork", "child": aux}
    return None


def _read(path: str, link: bool = False):
    try:
        if link:
            return os.readlink(path), None
        with open(path, "rb") as fh:
            return fh.read(), None
    except OSError as exc:
        return None, exc.errno


def procfs_snapshot(pid: int) -> dict:
    """What a /proc-based agent can learn about ``pid`` right now (fields are None on failure)."""
    snap: dict = {"t": round(time.time(), 6)}
    exe, err = _read(f"/proc/{pid}/exe", link=True)
    snap["exe"], snap["exe_err"] = exe, err
    raw, err = _read(f"/proc/{pid}/cmdline")
    snap["argv"] = raw.decode(errors="surrogateescape").split("\0")[:-1] if raw else None
    snap["cwd"], _ = _read(f"/proc/{pid}/cwd", link=True)
    luid, _ = _read(f"/proc/{pid}/loginuid")
    snap["loginuid"] = luid.decode().strip() if luid else None
    status, _ = _read(f"/proc/{pid}/status")
    ppid = uid = None
    if status:
        for line in status.decode(errors="replace").splitlines():
            if line.startswith("PPid:"):
                ppid = int(line.split()[1])
            elif line.startswith("Uid:"):
                uid = int(line.split()[1])
    snap["ppid"], snap["uid"] = ppid, uid
    if ppid:
        snap["parent_exe"], _ = _read(f"/proc/{ppid}/exe", link=True)
        praw, _ = _read(f"/proc/{ppid}/cmdline")
        snap["parent_argv"] = praw.decode(errors="surrogateescape").split("\0")[:-1] if praw else None
    return snap


class ExecSensor:
    """Loaded and attached execwit object; :meth:`records` yields decoded records."""

    def __init__(self, obj_path: str | Path = DEFAULT_OBJECT, max_args: int = 0, arg_len: int = 0,
                 procfs: bool = True):
        self.stats_fd = enable_run_stats()
        self.obj = BpfObject(obj_path, attach=False)
        child_off = tracepoint_field_offset("sched", "sched_process_fork", "child_pid")
        for idx, val in ((0, max_args), (1, arg_len), (2, child_off)):
            self.obj.map_update("config", struct.pack("<I", idx), struct.pack("<I", val))
        for p in self.obj.progs:
            self.obj.attach(p)
        self.rb = self.obj.ringbuf("events")
        self.procfs = procfs
        self.boot_offset = time.time() - time.clock_gettime(time.CLOCK_BOOTTIME)

    def records(self, timeout: float = 0.2):
        for raw in self.rb.poll(timeout):
            rec = decode(raw, self.boot_offset)
            if rec is None:
                continue
            if rec["type"] == "exec" and self.procfs:
                rec["procfs"] = procfs_snapshot(rec["pid"])
            yield rec

    def stats(self) -> dict:
        """In-kernel health and cost: record counters and per-program run statistics."""
        counters = {name: struct.unpack("<Q", self.obj.map_lookup("counters", struct.pack("<I", i)))[0]
                    for i, name in enumerate(COUNTERS)}
        return {"counters": counters, "programs": self.obj.prog_stats(), "run_stats": self.stats_fd is not None}

    def close(self) -> None:
        self.rb.close()
        self.obj.close()
        if self.stats_fd is not None:
            os.close(self.stats_fd)
            self.stats_fd = None


def run(out_path: str | Path, obj_path: str | Path = DEFAULT_OBJECT, duration: float | None = None,
        max_args: int = 0, arg_len: int = 0, ready_path: str | Path | None = None) -> int:
    """Write records to ``out_path`` until SIGTERM/SIGINT or ``duration`` seconds."""
    sensor = ExecSensor(obj_path, max_args=max_args, arg_len=arg_len)
    stop = {"flag": False}
    signal.signal(signal.SIGTERM, lambda *_: stop.update(flag=True))
    signal.signal(signal.SIGINT, lambda *_: stop.update(flag=True))
    if ready_path:
        Path(ready_path).write_text("ready\n")
    end = time.time() + duration if duration else None
    n = 0
    with open(out_path, "w", encoding="utf-8", buffering=1 << 16) as fh:
        while end is None or time.time() < end:
            got = 0
            for rec in sensor.records(0.05):
                fh.write(json.dumps(rec) + "\n")
                n += 1
                got += 1
            if stop["flag"] and not got:          # drain before leaving
                break
    Path(str(out_path) + ".stats.json").write_text(json.dumps(sensor.stats(), indent=1) + "\n")
    sensor.close()
    return n
