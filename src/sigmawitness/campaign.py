"""Run a witness campaign on the local kernel (Linux, root).

Both raw sensors run at the same time - the kernel-audit collector and the
execwit eBPF sensor - while every witness is executed once. Two variants are
run: ``short`` (the stub exits at once, like most real commands) and ``long``
(the stub lives 1.5 s), which separates timing effects from missing fields.

The full raw streams stay in ``<out>/raw`` (not meant for publication: they
contain every process of the host). The records that belong to witness
processes - and nothing else - are extracted to ``<out>/<variant>/`` together
with the ground truth, and are what the evaluation reads.
"""

from __future__ import annotations

import json
import multiprocessing as mp
import os
import platform
import re
import time
import traceback
from pathlib import Path

from .runner import WitnessRunner
from .sensors import audit as audit_sensor
from .sensors import ebpf as ebpf_sensor

VARIANTS = ("short", "long")
_PID = re.compile(r"\bpid=(\d+)")


def _sensor_main(name: str, out: str, ready: str, err: str, kwargs: dict) -> None:
    try:
        fn = audit_sensor.run if name == "audit" else ebpf_sensor.run
        fn(out, ready_path=ready, **kwargs)
    except BaseException:                           # noqa: BLE001 - reported to the parent
        Path(err).write_text(traceback.format_exc())


def _start_sensors(raw: Path, ebpf_obj: str | None, timeout: float = 20.0) -> dict:
    ctx = mp.get_context("fork")
    procs = {}
    for name in ("audit", "ebpf"):
        if name == "ebpf" and not ebpf_obj:
            continue
        files = {k: str(raw / f"{name}.{k}") for k in ("jsonl", "ready", "err")}
        for f in ("ready", "err"):
            Path(files[f]).unlink(missing_ok=True)
        kwargs = {"obj_path": ebpf_obj} if name == "ebpf" else {}
        p = ctx.Process(target=_sensor_main, args=(name, files["jsonl"], files["ready"], files["err"], kwargs))
        p.start()
        procs[name] = (p, files)
    t_end = time.time() + timeout
    status = {}
    for name, (p, files) in procs.items():
        while time.time() < t_end and not os.path.exists(files["ready"]) and p.is_alive():
            time.sleep(0.05)
        if os.path.exists(files["ready"]):
            status[name] = "ok"
        else:
            err = Path(files["err"]).read_text() if os.path.exists(files["err"]) else "did not start"
            status[name] = "unavailable: " + err.strip().splitlines()[-1][:300]
            p.join(1)
    return {"procs": procs, "status": status}


def _stop_sensors(state: dict) -> None:
    for p, _files in state["procs"].values():
        if p.is_alive():
            p.terminate()
    for p, _files in state["procs"].values():
        p.join(30)


def _load(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def extract(audit: list[dict], ebpf: list[dict], truth: list[dict]) -> tuple[list[dict], list[dict]]:
    """Keep only the records of witness processes (launchers and witnesses)."""
    launchers = {t["launcher_pid"] for t in truth}
    pids = launchers | {t["child_pid"] for t in truth}
    serials = set()
    for r in audit:
        if r["type"] == "SYSCALL":
            m = _PID.search(r["body"])
            if m and int(m.group(1)) in pids:
                serials.add(r["serial"])
    audit_out = [r for r in audit if r["serial"] in serials]
    ebpf_out = []
    for r in ebpf:
        keep = (r["type"] == "fork" and r["child"] in pids) or \
               (r["type"] == "args" and (r["pid"] in pids or r["tgid"] in pids)) or \
               (r["type"] == "exec" and r["pid"] in pids)
        if not keep:
            continue
        if r["type"] == "exec" and r["pid"] in launchers and r.get("procfs"):
            # the launcher's own parent is the campaign driver: not part of the experiment
            r = r | {"procfs": r["procfs"] | {"parent_exe": None, "parent_argv": None}}
        ebpf_out.append(r)
    return audit_out, ebpf_out


def run(witnesses, out_dir: str | Path, wexec: str | Path | None = None, ebpf_obj: str | Path | None = None,
        variants=VARIANTS, gap: float = 0.02) -> dict:
    out = Path(out_dir)
    runner = WitnessRunner(wexec) if wexec else WitnessRunner()
    meta = {"kernel": f"Linux {platform.release()} ({platform.machine()})", "started": time.time(),
            "witnesses": len(witnesses), "variants": {}}
    for variant in variants:
        raw = out / "raw" / variant
        raw.mkdir(parents=True, exist_ok=True)
        state = _start_sensors(raw, str(ebpf_obj) if ebpf_obj else None)
        time.sleep(0.5)
        truth = runner.run_all(witnesses, slow=(variant == "long"), gap=gap)
        time.sleep(1.5)
        _stop_sensors(state)
        a, e = extract(_load(raw / "audit.jsonl"), _load(raw / "ebpf.jsonl"), truth)
        vdir = out / variant
        vdir.mkdir(parents=True, exist_ok=True)
        for name, recs in (("audit", a), ("ebpf", e)):
            with open(vdir / f"{name}.jsonl", "w", encoding="utf-8") as fh:
                for r in recs:
                    fh.write(json.dumps(r, sort_keys=True) + "\n")
        (vdir / "truth.json").write_text(json.dumps(truth, indent=1))
        meta["variants"][variant] = {"sensors": state["status"], "witness_failures":
                                     sum(1 for t in truth if t["exit"] != 0 or t["child_pid"] < 0)}
        stats = raw / "ebpf.jsonl.stats.json"
        if stats.exists():                      # eBPF sensor health and in-kernel cost for the whole variant
            meta["variants"][variant]["ebpf_stats"] = json.loads(stats.read_text())
    runner.close()
    meta["finished"] = time.time()
    (out / "campaign.json").write_text(json.dumps(meta, indent=1))
    return meta
