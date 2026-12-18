"""Minimal, dependency-free BPF object loader (Linux, root).

Enough for the project's sensor objects and nothing more: maps declared in a
legacy ``maps`` section (``type, key_size, value_size, max_entries, flags``),
programs in ``tracepoint/<category>/<event>`` sections (attached through a
tracepoint perf event, as libbpf does) and ``raw_tracepoint/<name>`` sections
(attached with ``BPF_RAW_TRACEPOINT_OPEN``), and map relocations of
``ld_imm64`` instructions.
No libbpf, BTF or compiler is needed at run time, so the same code runs on
minimal hosts and on CI runners.
"""

from __future__ import annotations

import ctypes
import mmap
import os
import select
import struct
from pathlib import Path

LIBC = ctypes.CDLL(None, use_errno=True)
SYS_BPF = {"x86_64": 321, "aarch64": 280}[os.uname().machine]
SYS_PERF_EVENT_OPEN = {"x86_64": 298, "aarch64": 241}[os.uname().machine]
BPF_MAP_CREATE, BPF_MAP_LOOKUP_ELEM, BPF_MAP_UPDATE_ELEM, BPF_PROG_LOAD = 0, 1, 2, 5
BPF_OBJ_GET_INFO_BY_FD, BPF_RAW_TRACEPOINT_OPEN, BPF_ENABLE_STATS, BPF_STATS_RUN_TIME = 15, 17, 32, 0
PROG_INFO_SIZE, PROG_INFO_RUN_STATS = 232, 192     # sizeof(struct bpf_prog_info), offsetof(run_time_ns)
BPF_MAP_TYPE_RINGBUF = 27
BPF_PROG_TYPE_TRACEPOINT, BPF_PROG_TYPE_RAW_TRACEPOINT = 5, 17
BPF_PSEUDO_MAP_FD = 1
PERF_TYPE_TRACEPOINT = 2
PERF_FLAG_FD_CLOEXEC = 8
PERF_EVENT_IOC_ENABLE, PERF_EVENT_IOC_SET_BPF = 0x2400, 0x40042408
RINGBUF_BUSY, RINGBUF_DISCARD = 1 << 31, 1 << 30
TRACEFS = ("/sys/kernel/tracing", "/sys/kernel/debug/tracing")
SHT_PROGBITS, SHT_SYMTAB, SHT_REL = 1, 2, 9
STT_SECTION = 3


def _sys(nr: int, *args) -> int:
    ret = LIBC.syscall(ctypes.c_long(nr), *args)
    if ret < 0:
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err))
    return ret


def bpf(cmd: int, attr: bytes) -> int:
    buf = ctypes.create_string_buffer(attr, len(attr))
    return _sys(SYS_BPF, ctypes.c_int(cmd), buf, ctypes.c_uint(len(attr)))


def enable_run_stats() -> int | None:
    """Turn on per-program run counters while the returned fd stays open (None if refused)."""
    try:
        return bpf(BPF_ENABLE_STATS, struct.pack("<I", BPF_STATS_RUN_TIME).ljust(8, b"\0"))
    except OSError:
        return None


def tracefs_root() -> Path:
    roots = list(TRACEFS)
    try:
        with open("/proc/mounts", encoding="utf-8") as fh:
            roots += [ln.split()[1] for ln in fh if ln.split()[2:3] == ["tracefs"]]
    except OSError:
        pass
    for r in roots:
        if (Path(r) / "events").is_dir():
            return Path(r)
    os.makedirs(TRACEFS[0], exist_ok=True)                 # mount it, as libbpf users do
    if LIBC.mount(b"nodev", TRACEFS[0].encode(), b"tracefs", 0, None) != 0:
        raise OSError(ctypes.get_errno(), "cannot mount tracefs")
    return Path(TRACEFS[0])


def tracepoint_field_offset(category: str, event: str, field: str) -> int:
    fmt = (tracefs_root() / "events" / category / event / "format").read_text()
    for line in fmt.splitlines():
        if f" {field};" in line and "offset:" in line:
            return int(line.split("offset:")[1].split(";")[0])
    raise KeyError(f"{category}/{event} has no field {field}")


def parse_object(path: str | Path) -> dict:
    """Programs (with map relocations), map definitions and license of a BPF ELF object."""
    data = Path(path).read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError("expected a 64-bit little-endian ELF object")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    secs = []
    for i in range(shnum):
        name, typ, flags, _a, off, size, link, info, _al, _es = struct.unpack_from(
            "<IIQQQQIIQQ", data, shoff + i * shentsize)
        secs.append({"name_off": name, "type": typ, "flags": flags, "off": off, "size": size,
                     "link": link, "info": info})

    def cstr(off: int) -> str:
        return data[off:data.index(b"\0", off)].decode()

    for s in secs:
        s["name"] = cstr(secs[shstrndx]["off"] + s["name_off"])
    symtab = next(s for s in secs if s["type"] == SHT_SYMTAB)
    strtab = secs[symtab["link"]]
    syms = []
    for k in range(symtab["size"] // 24):
        st_name, st_info, _o, st_shndx, st_value, st_size = struct.unpack_from(
            "<IBBHQQ", data, symtab["off"] + 24 * k)
        syms.append({"name": cstr(strtab["off"] + st_name), "type": st_info & 0xF, "shndx": st_shndx,
                     "value": st_value, "size": st_size})
    maps_idx = next((i for i, s in enumerate(secs) if s["name"] == "maps"), None)
    maps = {}
    if maps_idx is not None:
        base = secs[maps_idx]["off"]
        for sym in syms:
            if sym["shndx"] == maps_idx and sym["type"] != STT_SECTION and sym["name"]:
                maps[sym["name"]] = dict(zip(("type", "key_size", "value_size", "max_entries", "flags"),
                                             struct.unpack_from("<5I", data, base + sym["value"]),
                                             strict=True)) | {"offset": sym["value"]}
    progs = []
    for i, s in enumerate(secs):
        if s["type"] != SHT_PROGBITS or not s["name"].startswith(("tracepoint/", "raw_tracepoint/")):
            continue
        func = next((y["name"] for y in syms if y["shndx"] == i and y["type"] == 2), s["name"])
        insns = bytearray(data[s["off"]:s["off"] + s["size"]])
        relocs = []
        for r in secs:
            if r["type"] == SHT_REL and r["info"] == i:
                for k in range(r["size"] // 16):
                    r_off, r_info = struct.unpack_from("<QQ", data, r["off"] + 16 * k)
                    sym = syms[r_info >> 32]
                    if sym["shndx"] != maps_idx:
                        raise ValueError(f"{s['name']}: unsupported relocation to {sym['name']!r}")
                    if sym["type"] == STT_SECTION:          # section-relative: imm holds the offset
                        imm, = struct.unpack_from("<i", insns, r_off + 4)
                        name = next(n for n, m in maps.items() if m["offset"] == imm)
                    else:
                        name = sym["name"]
                    relocs.append((r_off, name))
        if s["name"].startswith("raw_tracepoint/"):
            kind, category, event = "raw", None, s["name"].split("/", 1)[1]
        else:
            kind, (_, category, event) = "tp", s["name"].split("/", 2)
        progs.append({"section": s["name"], "name": func, "kind": kind, "category": category, "event": event,
                      "insns": insns, "relocs": relocs})
    lic = next(s for s in secs if s["name"] == "license")
    license_ = data[lic["off"]:lic["off"] + lic["size"]].split(b"\0")[0]
    return {"maps": maps, "progs": progs, "license": license_}


class RingBuffer:
    """Consumer side of a BPF ring-buffer map (mmap'ed, epoll-driven)."""

    def __init__(self, map_fd: int, size: int):
        self.page, self.size = mmap.PAGESIZE, size
        self.cons = mmap.mmap(map_fd, self.page, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE, offset=0)
        self.prod = mmap.mmap(map_fd, self.page + 2 * size, mmap.MAP_SHARED, mmap.PROT_READ, offset=self.page)
        self.ep = select.epoll()
        self.ep.register(map_fd, select.EPOLLIN)

    def poll(self, timeout: float = 0.2):
        """Yield the raw bytes of every record available within ``timeout`` seconds."""
        self.ep.poll(timeout)
        cons, = struct.unpack_from("<Q", self.cons, 0)
        prod, = struct.unpack_from("<Q", self.prod, 0)
        mask = self.size - 1
        while cons < prod:
            off = self.page + (cons & mask)
            ln, = struct.unpack_from("<I", self.prod, off)
            if ln & RINGBUF_BUSY:
                break
            sz = ln & ~(RINGBUF_BUSY | RINGBUF_DISCARD)
            if not ln & RINGBUF_DISCARD:
                yield bytes(self.prod[off + 8:off + 8 + sz])          # data pages are mapped twice
            cons += (sz + 8 + 7) & ~7
            struct.pack_into("<Q", self.cons, 0, cons)

    def close(self) -> None:
        self.ep.close()
        self.cons.close()
        self.prod.close()


class BpfObject:
    """Create the maps, load and attach every tracepoint program of an object."""

    def __init__(self, path: str | Path, attach: bool = True):
        spec = parse_object(path)
        self.fds: list[int] = []
        self.map_fds: dict[str, int] = {}
        self.maps = spec["maps"]
        for name, m in spec["maps"].items():
            attr = struct.pack("<IIIIIII16s", m["type"], m["key_size"], m["value_size"], m["max_entries"],
                               m["flags"], 0, 0, name[:15].encode().ljust(16, b"\0")).ljust(72, b"\0")
            self.map_fds[name] = bpf(BPF_MAP_CREATE, attr)
            self.fds.append(self.map_fds[name])
        self.prog_fds: dict[str, int] = {}
        self.progs = spec["progs"]
        for p in spec["progs"]:
            insns = p["insns"]
            for r_off, name in p["relocs"]:
                insns[r_off + 1] = (insns[r_off + 1] & 0x0F) | (BPF_PSEUDO_MAP_FD << 4)
                struct.pack_into("<i", insns, r_off + 4, self.map_fds[name])
            ptype = BPF_PROG_TYPE_RAW_TRACEPOINT if p["kind"] == "raw" else BPF_PROG_TYPE_TRACEPOINT
            self.prog_fds[p["section"]] = self._load(p["name"], bytes(insns), spec["license"], ptype)
            self.fds.append(self.prog_fds[p["section"]])
        if attach:
            for p in spec["progs"]:
                self.attach(p)

    def _load(self, name: str, insns: bytes, license_: bytes, prog_type: int = BPF_PROG_TYPE_TRACEPOINT) -> int:
        ibuf = ctypes.create_string_buffer(insns, len(insns))
        lbuf = ctypes.create_string_buffer(license_ + b"\0")
        for level, size in ((0, 0), (1, 1 << 22)):
            log = ctypes.create_string_buffer(max(size, 1))
            attr = struct.pack("<IIQQIIQII16s", prog_type, len(insns) // 8,
                               ctypes.addressof(ibuf), ctypes.addressof(lbuf), level, size,
                               ctypes.addressof(log) if size else 0, 0, 0,
                               name[:15].encode().ljust(16, b"\0")).ljust(128, b"\0")
            try:
                return bpf(BPF_PROG_LOAD, attr)
            except OSError as exc:
                if level:
                    tail = log.value.decode(errors="replace")[-2000:]
                    raise OSError(exc.errno, f"verifier rejected {name}: {tail}") from exc
        raise AssertionError("unreachable")

    def attach(self, prog: dict) -> int:
        if prog["kind"] == "raw":
            return self.attach_raw_tracepoint(prog["section"], prog["event"])
        return self.attach_tracepoint(prog["section"], prog["category"], prog["event"])

    def attach_raw_tracepoint(self, section: str, name: str) -> int:
        nbuf = ctypes.create_string_buffer(name.encode())
        fd = bpf(BPF_RAW_TRACEPOINT_OPEN, struct.pack("<QI", ctypes.addressof(nbuf),
                                                      self.prog_fds[section]).ljust(16, b"\0"))
        self.fds.append(fd)
        return fd

    def attach_tracepoint(self, section: str, category: str, event: str) -> int:
        tp = int((tracefs_root() / "events" / category / event / "id").read_text())
        pattr = ctypes.create_string_buffer(struct.pack("<IIQQ", PERF_TYPE_TRACEPOINT, 128, tp, 1).ljust(128, b"\0"))
        fd = _sys(SYS_PERF_EVENT_OPEN, pattr, ctypes.c_int(-1), ctypes.c_int(0), ctypes.c_int(-1),
                  ctypes.c_ulong(PERF_FLAG_FD_CLOEXEC))
        self.fds.append(fd)
        if LIBC.ioctl(fd, PERF_EVENT_IOC_SET_BPF, self.prog_fds[section]) != 0 or \
                LIBC.ioctl(fd, PERF_EVENT_IOC_ENABLE, 0) != 0:
            raise OSError(ctypes.get_errno(), f"cannot attach {section}")
        return fd

    def prog_stats(self) -> dict:
        """Per program: times run, total run time and runs skipped because of recursion."""
        out = {}
        for p in self.progs:
            info = ctypes.create_string_buffer(PROG_INFO_SIZE)
            bpf(BPF_OBJ_GET_INFO_BY_FD, struct.pack("<IIQ", self.prog_fds[p["section"]], PROG_INFO_SIZE,
                                                    ctypes.addressof(info)))
            run_ns, run_cnt, misses = struct.unpack_from("<QQQ", info.raw, PROG_INFO_RUN_STATS)
            out[p["event"]] = {"run_cnt": run_cnt, "run_time_ns": run_ns, "recursion_misses": misses}
        return out

    def map_lookup(self, name: str, key: bytes) -> bytes:
        kbuf = ctypes.create_string_buffer(key, len(key))
        vbuf = ctypes.create_string_buffer(self.maps[name]["value_size"])
        bpf(BPF_MAP_LOOKUP_ELEM, struct.pack("<IIQQQ", self.map_fds[name], 0, ctypes.addressof(kbuf),
                                             ctypes.addressof(vbuf), 0))
        return vbuf.raw

    def map_update(self, name: str, key: bytes, value: bytes) -> None:
        kbuf = ctypes.create_string_buffer(key, len(key))
        vbuf = ctypes.create_string_buffer(value, len(value))
        bpf(BPF_MAP_UPDATE_ELEM, struct.pack("<IIQQQ", self.map_fds[name], 0, ctypes.addressof(kbuf),
                                             ctypes.addressof(vbuf), 0))

    def ringbuf(self, name: str) -> RingBuffer:
        m = self.maps[name]
        if m["type"] != BPF_MAP_TYPE_RINGBUF:
            raise ValueError(f"{name} is not a ring buffer")
        return RingBuffer(self.map_fds[name], m["max_entries"])

    def close(self) -> None:
        for fd in reversed(self.fds):
            try:
                os.close(fd)
            except OSError:
                pass
        self.fds.clear()
