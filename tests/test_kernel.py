"""Tests that need root and a real kernel (run in the CI campaign job)."""

import os
import subprocess
import time
from pathlib import Path

import pytest

from sigmawitness.sensors.bpfload import parse_object

ROOT = Path(__file__).resolve().parents[1]
OBJ = ROOT / "sensors" / "linux-ebpf" / "execwit.bpf.o"
WEXEC = ROOT / "stubs" / "wexec"
needs_root = pytest.mark.skipif(os.geteuid() != 0, reason="needs root")


@pytest.mark.skipif(not OBJ.exists(), reason="BPF object not built")
def test_object_layout():
    spec = parse_object(OBJ)
    assert set(spec["maps"]) == {"events", "scratch", "config", "counters"}
    assert {p["event"] for p in spec["progs"]} == {"sys_enter_execve", "sys_enter_execveat", "sys_enter",
                                                     "sched_process_exec", "sched_process_fork"}
    assert {p["kind"] for p in spec["progs"] if p["event"] == "sys_enter"} == {"raw"}
    assert spec["license"] == b"GPL"


def _diagnose(recs: list[dict], stats: dict | None) -> str:
    kinds: dict = {}
    for r in recs:
        key = r["type"] + (":" + r["hook"] if "hook" in r else "")
        kinds[key] = kinds.get(key, 0) + 1
    return f"records={kinds} stats={stats}"


@needs_root
@pytest.mark.skipif(not OBJ.exists(), reason="BPF object not built")
def test_ebpf_sensor_captures_argv_on_every_cpu():
    """One probe exec per CPU. The raw sys_enter hook must see all of them; the syscall tracepoint hook
    must at least see the one on CPU 0, where its perf event lives (some kernels run it nowhere else)."""
    from sigmawitness.sensors.ebpf import ExecSensor
    try:
        s = ExecSensor(OBJ)
    except PermissionError:
        if os.environ.get("SWIT_REQUIRE_BPF"):
            raise
        pytest.skip("bpf() is not permitted on this host")
    cpus = sorted(os.sched_getaffinity(0))
    probes: dict[int, tuple[int, list[str]]] = {}
    recs, stats = [], None
    try:
        time.sleep(0.2)
        for c in cpus:
            argv = ["/bin/echo", f"witness probe {c}", "-x"]
            p = subprocess.Popen(argv, stdout=subprocess.DEVNULL, preexec_fn=lambda c=c: os.sched_setaffinity(0, {c}))
            p.wait()
            probes[p.pid] = (c, argv)
        deadline = time.time() + 3
        while time.time() < deadline:
            recs += list(s.records(0.1))
            done = {r["pid"] for r in recs if r["type"] == "args" and r["hook"] == "raw"} & \
                {r["pid"] for r in recs if r["type"] == "exec"}
            if set(probes) <= done:
                recs += list(s.records(0.3))
                break
        stats = s.stats()
    finally:
        s.close()
    why = _diagnose(recs, stats)
    per_cpu = {}
    for pid, (c, argv) in probes.items():
        got = {r["hook"]: r["args"] for r in recs if r["type"] == "args" and r["pid"] == pid}
        ex = [r for r in recs if r["type"] == "exec" and r["pid"] == pid]
        assert got.get("raw") == argv, f"cpu {c}: {got} | {why}"
        assert ex and ex[0]["cpu"] == c and ex[0]["fname"] == argv[0], f"cpu {c}: {ex} | {why}"
        per_cpu[c] = {"tp": got.get("tp") == argv, "raw": True}
    print("argv capture per CPU:", per_cpu)
    if 0 in per_cpu:
        assert per_cpu[0]["tp"], why
    assert any(r["type"] == "fork" for r in recs), why
    c = stats["counters"]
    assert c["args_tp_lost"] == c["args_raw_lost"] == c["exec_lost"] == c["fork_lost"] == 0, why


@needs_root
@pytest.mark.skipif(not WEXEC.exists(), reason="wexec not built")
def test_runner_is_isolated():
    from sigmawitness.runner import WitnessRunner
    from sigmawitness.witness import Witness
    w = Witness(rule_id="t", image="/usr/local/bin/swit-isolation-probe", argv=["swit-isolation-probe", "-x"],
                parent_image="/usr/local/libexec/swit/wlaunch", parent_argv=["wlaunch"], cwd="/var/opt/swit-probe",
                uid=0, loginuid=None, expected={}, conjunction=0)
    r = WitnessRunner(WEXEC)
    gt = r.run(w)
    r.close()
    assert gt["exit"] == 0 and gt["child_pid"] > 0
    assert not os.path.exists(w.image) and not os.path.exists(w.cwd)
