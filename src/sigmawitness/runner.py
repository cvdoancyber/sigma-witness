"""Realise witnesses as inert executions (Linux, root).

For every witness a child process enters a private mount namespace, mounts a
tmpfs for scratch space and an overlay on the nearest existing ancestor of
each path the witness needs, so that the ``wexec`` binary can appear at the
witness image and parent-image paths (and the working directory can exist)
*inside that namespace only*. Nothing on the host file system is created,
modified or shadowed. The child then executes ``wexec`` as the parent with
the parent argv; ``wexec`` forks and executes itself at the image path with
the witness argv and does nothing (see ``stubs/wexec.c``).
"""

from __future__ import annotations

import ctypes
import os
import posixpath
import time
from dataclasses import dataclass
from pathlib import Path

from .witness import Witness

LIBC = ctypes.CDLL(None, use_errno=True)
MS_REC, MS_PRIVATE = 0x4000, 1 << 18
ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "LANG": "C"}
DEFAULT_WEXEC = Path(__file__).resolve().parents[2] / "stubs" / "wexec"


def _mount(src: str | None, target: str, fstype: str | None, flags: int, data: str | None) -> None:
    if LIBC.mount(src.encode() if src else None, target.encode(), fstype.encode() if fstype else None,
                  ctypes.c_ulong(flags), data.encode() if data else None) != 0:
        err = ctypes.get_errno()
        raise OSError(err, f"mount {fstype or ''} on {target}: {os.strerror(err)}")


def _nearest_dir(path: str) -> str:
    p = path
    while not os.path.isdir(p):
        p = posixpath.dirname(p)
    return p


def overlay_roots(files: list[str], dirs: list[str]) -> list[str]:
    """Directories to overlay so that every file can be written and every dir created."""
    need = {_nearest_dir(posixpath.dirname(f)) for f in files}
    need |= {_nearest_dir(d) for d in dirs if not os.path.isdir(d)}
    roots: list[str] = []
    for r in sorted({os.path.realpath(x) for x in need}, key=len):
        if not any(r == c or r.startswith(c.rstrip("/") + "/") for c in roots):
            roots.append(r)
    if "/" in roots:
        raise ValueError("refusing to overlay /")
    return roots


def _unshare_mount_ns() -> None:
    if hasattr(os, "unshare"):                    # Python >= 3.12
        os.unshare(os.CLONE_NEWNS)
    elif LIBC.unshare(0x00020000) != 0:           # CLONE_NEWNS
        raise OSError(ctypes.get_errno(), "unshare(CLONE_NEWNS)")


def _stage(w: Witness, binary: bytes, scratch: str) -> None:
    _unshare_mount_ns()
    _mount(None, "/", None, MS_REC | MS_PRIVATE, None)
    _mount("tmpfs", scratch, "tmpfs", 0, "size=64m,mode=0700")
    files = [w.image, w.parent_image]
    for i, root in enumerate(overlay_roots(files, [w.cwd])):
        up, work = f"{scratch}/u{i}", f"{scratch}/w{i}"
        os.makedirs(up)
        os.makedirs(work)
        _mount("overlay", root, "overlay", 0, f"lowerdir={root},upperdir={up},workdir={work}")
    os.makedirs(w.cwd, exist_ok=True)
    for path in dict.fromkeys(files):
        os.makedirs(posixpath.dirname(path), exist_ok=True)
        if os.path.lexists(path):
            os.unlink(path)                       # a whiteout in the overlay, not on the host
        with open(path, "wb") as fh:
            fh.write(binary)
        os.chmod(path, 0o755)


def job_bytes(w: Witness, slow: bool) -> bytes:
    fields = [w.image, w.cwd, str(w.uid), "-" if w.loginuid is None else str(w.loginuid),
              "1" if slow else "0", str(len(w.argv)), *w.argv]
    return b"".join(f.encode("utf-8", "surrogateescape") + b"\0" for f in fields)


@dataclass
class Started:
    witness: Witness
    launcher_pid: int
    pid_fd: int
    t_start: float
    cpu: int | None = None


class WitnessRunner:
    def __init__(self, wexec: str | Path = DEFAULT_WEXEC, scratch: str = "/run/swit-scratch"):
        self.binary = Path(wexec).read_bytes()
        self.scratch = scratch
        os.makedirs(scratch, exist_ok=True)

    def start(self, w: Witness, slow: bool = False, cpu: int | None = None) -> Started:
        spec_r, spec_w = os.pipe()
        pid_r, pid_w = os.pipe()
        t0 = time.time()
        pid = os.fork()
        if pid == 0:                                   # child: stage, then become the parent process
            try:
                os.close(spec_w)
                os.close(pid_r)
                if cpu is not None:                    # the witness inherits the launcher's CPU
                    os.sched_setaffinity(0, {cpu})
                _stage(w, self.binary, self.scratch)
                a, b = os.dup(spec_r), os.dup(pid_w)
                os.dup2(a, 3)
                os.dup2(b, 4)
                for fd in {a, b, spec_r, pid_w} - {3, 4}:
                    os.close(fd)
                os.execve(w.parent_image, w.parent_argv, ENV)
            except BaseException:                      # noqa: BLE001 - never return into the parent's code
                os._exit(126)
        os.close(spec_r)
        os.close(pid_w)
        os.write(spec_w, job_bytes(w, slow))
        os.close(spec_w)
        return Started(w, pid, pid_r, t0, cpu)

    @staticmethod
    def finish(s: Started) -> dict:
        raw = b""
        while chunk := os.read(s.pid_fd, 64):
            raw += chunk
        os.close(s.pid_fd)
        _, status = os.waitpid(s.launcher_pid, 0)
        child = int(raw.strip() or -1)
        return {"rule_id": s.witness.rule_id, "launcher_pid": s.launcher_pid, "child_pid": child,
                "t_start": round(s.t_start, 6), "t_end": round(time.time(), 6),
                "exit": os.waitstatus_to_exitcode(status), "cpu": s.cpu}

    def run(self, w: Witness, slow: bool = False, cpu: int | None = None) -> dict:
        return self.finish(self.start(w, slow, cpu))

    def run_all(self, witnesses: list[Witness], slow: bool = False, gap: float = 0.02,
                pin: bool = True) -> list[dict]:
        """Sequential for short-lived witnesses; overlapping (all started, then reaped) for slow ones.

        With ``pin``, witness ``i`` runs on the ``i``-th usable CPU modulo their number, so that every
        CPU is exercised equally and per-CPU sensor behaviour can be told apart.
        """
        cpus = sorted(os.sched_getaffinity(0)) if pin else [None]
        if not slow:
            out = []
            for i, w in enumerate(witnesses):
                out.append(self.run(w, cpu=cpus[i % len(cpus)]))
                time.sleep(gap)
            return out
        started = []
        for i, w in enumerate(witnesses):
            started.append(self.start(w, slow=True, cpu=cpus[i % len(cpus)]))
            time.sleep(gap)
        return [self.finish(s) for s in started]

    def close(self) -> None:
        try:
            os.rmdir(self.scratch)
        except OSError:
            pass
