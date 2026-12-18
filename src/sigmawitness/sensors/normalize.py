"""Turn raw sensor records into Sigma ``process_creation`` events, one design at a time.

Six sensor designs are derived from two raw streams recorded at the same time:

=================  ======  =========================================================
design             stream  how each Sigma field is obtained
=================  ======  =========================================================
audit-execve       audit   Image = SYSCALL ``exe``; CommandLine = EXECVE args;
                           CurrentDirectory = CWD; User/LogonId = uid/auid;
                           parent fields from the stream's own process table
audit-proctitle    audit   as above, but CommandLine = PROCTITLE (kernel keeps
                           at most 128 bytes of it)
ebpf-kernel        ebpf    Image = filename handed to execve; CommandLine = argv
                           copied in the kernel from the syscalls:sys_enter_execve
                           tracepoint, capped like bcc's execsnoop (20 args x 128
                           bytes); parent from fork/exec records; no working
                           directory or login uid
ebpf-raw           ebpf    as ebpf-kernel, but argv is copied from the raw
                           tracepoint raw_syscalls:sys_enter (Falco/Tracee style)
ebpf-procfs        ebpf    kernel gives the pid only; every field is read from
                           /proc by user space as soon as the record arrives
ebpf-comm          ebpf    the 16-byte task name only (Image = comm)
=================  ======  =========================================================

Every function returns ``{pid: event}``; an event maps Sigma field names to
strings, or to None when the design cannot supply the field.
"""

from __future__ import annotations

import pwd
import re
from functools import lru_cache

DESIGNS = ("audit-execve", "audit-proctitle", "ebpf-kernel", "ebpf-raw", "ebpf-procfs", "ebpf-comm")
STREAM = {"audit-execve": "audit", "audit-proctitle": "audit", "ebpf-kernel": "ebpf", "ebpf-raw": "ebpf",
          "ebpf-procfs": "ebpf", "ebpf-comm": "ebpf"}
ARGV_HOOK = {"ebpf-kernel": "tp", "ebpf-raw": "raw"}       # which kernel hook supplies argv
BCC_MAX_ARGS, BCC_ARG_LEN = 20, 128            # bcc execsnoop defaults (MAXARG, ARGSIZE)
PROCTITLE_MAX = 128                            # kernel/audit: MAX_PROCTITLE_AUDIT_LEN
_KV = re.compile(r'([\w\[\]]+)=("(?:[^"]*)"|\S+)')
_HEX = re.compile(r"^(?:[0-9A-Fa-f]{2})+$")


@lru_cache(maxsize=4096)
def user_name(uid: int | None) -> str | None:
    if uid is None:
        return None
    try:
        return pwd.getpwuid(int(uid)).pw_name
    except (KeyError, ValueError):
        return str(uid)


# ----------------------------------------------------------------------------- audit
def audit_value(raw: str) -> str | None:
    """Decode one audit field value: quoted text, hex-encoded text, or (null)."""
    if raw.startswith('"') and raw.endswith('"') and len(raw) >= 2:
        return raw[1:-1]
    if raw in ("(null)", "?"):
        return None
    if _HEX.match(raw):
        return bytes.fromhex(raw).decode("utf-8", "surrogateescape")
    return raw


def audit_fields(body: str) -> dict[str, str]:
    return {k: v for k, v in _KV.findall(body)}


def _execve_args(records: list[dict]) -> list[str]:
    kv: dict[str, str] = {}
    for r in records:
        kv.update(audit_fields(r["body"]))
    argc = int(kv.get("argc", "0"))
    args = []
    for i in range(argc):
        if f"a{i}" in kv:
            args.append(audit_value(kv[f"a{i}"]) or "")
        elif f"a{i}_len" in kv:                          # long argument split into a<i>[k] chunks
            chunks, k = [], 0
            while f"a{i}[{k}]" in kv:
                chunks.append(kv[f"a{i}[{k}]"])
                k += 1
            joined = "".join(c.strip('"') for c in chunks)
            args.append(bytes.fromhex(joined).decode("utf-8", "surrogateescape") if _HEX.match(joined) else joined)
        else:
            args.append("")
    return args


def audit_events(records: list[dict], cmdline: str = "execve") -> dict[int, dict]:
    by_serial: dict[int, list[dict]] = {}
    for r in records:
        by_serial.setdefault(r["serial"], []).append(r)
    table: dict[int, tuple[str | None, str | None]] = {}
    events: dict[int, dict] = {}
    for serial in sorted(by_serial):
        group = by_serial[serial]
        sc = next((r for r in group if r["type"] == "SYSCALL"), None)
        if sc is None:
            continue
        f = audit_fields(sc["body"])
        if f.get("success") != "yes" or f.get("syscall") not in ("59", "322", "221", "281"):
            continue
        pid, ppid = int(f["pid"]), int(f["ppid"])
        image = audit_value(f.get("exe", "(null)"))
        if cmdline == "proctitle":
            pt = next((r for r in group if r["type"] == "PROCTITLE"), None)
            title = audit_value(audit_fields(pt["body"]).get("proctitle", "(null)")) if pt else None
            if title is not None and title.endswith("\0"):
                title = title[:-1]                       # terminator of the last argument
            cmd = title.replace("\0", " ") if title is not None else None
        else:
            ex = [r for r in group if r["type"] == "EXECVE"]
            cmd = " ".join(_execve_args(ex)) if ex else None
        cwd_rec = next((r for r in group if r["type"] == "CWD"), None)
        cwd = audit_value(audit_fields(cwd_rec["body"]).get("cwd", "(null)")) if cwd_rec else None
        parent = table.get(ppid, (None, None))
        events[pid] = {"Image": image, "CommandLine": cmd, "ParentImage": parent[0],
                       "ParentCommandLine": parent[1], "CurrentDirectory": cwd,
                       "User": user_name(int(f["uid"])) if "uid" in f else None,
                       "LogonId": f.get("auid")}
        table[pid] = (image, cmd)
    return events


# ----------------------------------------------------------------------------- eBPF
def _capped(args: list[str], max_args: int, arg_len: int) -> list[str]:
    return [a[:max(arg_len - 1, 0)] for a in args[:max_args]]


def ebpf_events(records: list[dict], design: str, max_args: int = BCC_MAX_ARGS,
                arg_len: int = BCC_ARG_LEN) -> dict[int, dict]:
    hook = ARGV_HOOK.get(design, "raw")
    parent_of: dict[int, int] = {}
    last_args: dict[int, dict] = {}
    table: dict[int, tuple[str | None, str | None, str | None]] = {}   # tgid -> image, cmdline, comm
    events: dict[int, dict] = {}
    for r in records:
        t = r["type"]
        if t == "fork":
            parent_of[r["child"]] = r["tgid"]
        elif t == "args":
            if r.get("hook", "tp") == hook:
                last_args[r["pid"]] = r
        elif t == "exec":
            pid = r["pid"]
            a = last_args.pop(r["old_pid"], None) or last_args.pop(pid, None)
            cmd = " ".join(_capped(a["args"], max_args, arg_len)) if a else None
            ppid = parent_of.get(pid)
            par = table.get(ppid, (None, None, None)) if ppid is not None else (None, None, None)
            user = user_name(r["uid"])
            if design in ARGV_HOOK:
                ev = {"Image": r["fname"], "CommandLine": cmd, "ParentImage": par[0], "ParentCommandLine": par[1],
                      "CurrentDirectory": None, "User": user, "LogonId": None}
            elif design == "ebpf-comm":
                ev = {"Image": r["comm"], "CommandLine": None, "ParentImage": par[2], "ParentCommandLine": None,
                      "CurrentDirectory": None, "User": user, "LogonId": None}
            elif design == "ebpf-procfs":
                p = r.get("procfs") or {}
                argv, pargv = p.get("argv"), p.get("parent_argv")
                ev = {"Image": p.get("exe"), "CommandLine": " ".join(argv) if argv else None,
                      "ParentImage": p.get("parent_exe"), "ParentCommandLine": " ".join(pargv) if pargv else None,
                      "CurrentDirectory": p.get("cwd"), "User": user_name(p.get("uid")),
                      "LogonId": p.get("loginuid")}
            else:
                raise ValueError(design)
            events[pid] = ev
            table[pid] = (r["fname"], cmd, r["comm"])
    return events


def events_for(design: str, streams: dict[str, list[dict]], **caps) -> dict[int, dict]:
    if design == "audit-execve":
        return audit_events(streams.get("audit", []), "execve")
    if design == "audit-proctitle":
        return audit_events(streams.get("audit", []), "proctitle")
    return ebpf_events(streams.get("ebpf", []), design, **caps)
