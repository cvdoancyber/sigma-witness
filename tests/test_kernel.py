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
    assert {p["event"] for p in spec["progs"]} == {"sys_enter_execve", "sys_enter_execveat", "sched_process_exec",
                                                     "sched_process_fork"}
    assert spec["license"] == b"GPL"


def _diagnose(recs: list[dict], stats: dict | None) -> str:
    kinds: dict = {}
    for r in recs:
        kinds[r["type"]] = kinds.get(r["type"], 0) + 1
    names = sorted({r["fname"] for r in recs if r["type"] in ("args", "exec")})[:12]
    return f"records={kinds} fnames={names} stats={stats}"


@needs_root
@pytest.mark.skipif(not OBJ.exists(), reason="BPF object not built")
def test_ebpf_sensor_captures_argv():
    from sigmawitness.sensors.ebpf import ExecSensor
    try:
        s = ExecSensor(OBJ)
    except PermissionError:
        if os.environ.get("SWIT_REQUIRE_BPF"):
            raise
        pytest.skip("bpf() is not permitted on this host")
    probe = ["/bin/echo", "witness probe", "-x"]
    recs, stats = [], None
    try:
        time.sleep(0.2)
        subprocess.run(probe, capture_output=True, check=True)
        deadline = time.time() + 3
        while time.time() < deadline:
            recs += list(s.records(0.1))
            seen = {r["type"] for r in recs if r.get("fname") == probe[0]}
            if {"args", "exec"} <= seen and any(r["type"] == "fork" for r in recs):
                break
        stats = s.stats()
    finally:
        s.close()
    why = _diagnose(recs, stats)
    args = [r for r in recs if r["type"] == "args" and r["fname"] == probe[0]]
    assert args and args[-1]["args"] == probe, why
    assert any(r["type"] == "exec" and r["fname"] == probe[0] for r in recs), why
    assert any(r["type"] == "fork" for r in recs), why
    assert stats["counters"]["args_lost"] == stats["counters"]["exec_lost"] == 0, why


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
