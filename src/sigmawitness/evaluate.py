"""Score a witness campaign: effective vs claimed coverage, root causes, predictions."""

from __future__ import annotations

import json
import posixpath
from collections import Counter, defaultdict
from pathlib import Path

from . import contract
from .matcher import rule_matches
from .sensors.normalize import DESIGNS, STREAM, ebpf_events, events_for
from .witness import FIELDS, IMAGE_DIRS, Witness, synthesize

FIELD_ORDER = ("Image", "CommandLine", "ParentImage", "ParentCommandLine", "CurrentDirectory", "User", "LogonId")
CAP_ARGS = (1, 2, 4, 8, 16, 20, 32)
CAP_LEN = (16, 32, 64, 128, 256)
STATIC_BUDGET = 64              # DNF conjunctions examined per rule in the static analysis


def _load_jsonl(p: Path) -> list[dict]:
    if not p.exists():
        return []
    with open(p, encoding="utf-8") as fh:
        return [json.loads(x) for x in fh if x.strip()]


def root_cause(rule, w: Witness, ev: dict | None, design: str | None = None, short_lived: bool = True) -> str:
    """Why a witness did not fire under a design (first failing field, in a fixed order).

    A field that is missing although the design's contract says it delivers it is ``record_lost``
    (the record carrying it never arrived); one the design cannot deliver at all is ``unavailable``.
    """
    if ev is None:
        return "event_missing"
    promised = contract.apply(w.expected, design, short_lived) if design else {}
    for f in FIELD_ORDER:
        if f not in rule.fields:
            continue
        exp, got = w.expected.get(f), ev.get(f)
        if exp is None or got == exp:
            continue
        if got is None:
            return f"record_lost:{f}" if promised.get(f) is not None else f"unavailable:{f}"
        if f in ("Image", "ParentImage"):
            if "/" not in got and posixpath.basename(exp)[:15] == got:
                return f"task_name_only:{f}"
            if contract.canonical(exp) == got:
                return f"path_canonicalised:{f}"
        if len(got) < len(exp) and exp.startswith(got.rstrip(" ")):
            return f"truncated:{f}"
        return f"value_differs:{f}"
    return "other"


def _technique_coverage(rows: list[dict], rules_by_id: dict) -> dict:
    claimed, effective = set(), set()
    for r in rows:
        techs = rules_by_id[r["rule_id"]].techniques
        claimed.update(techs)
        if r["fired"]:
            effective.update(techs)
    return {"claimed": len(claimed), "effective": len(effective), "lost": sorted(claimed - effective)}


def evaluate(rules, witnesses: list[Witness], campaign_dir: str | Path) -> dict:
    campaign_dir = Path(campaign_dir)
    meta = json.loads((campaign_dir / "campaign.json").read_text())
    rules_by_id = {r.rule_id: r for r in rules}
    wit = {w.rule_id: w for w in witnesses}
    out: dict = {"campaign": {k: meta[k] for k in ("kernel", "witnesses", "variants")}, "variants": {}}
    for variant, vmeta in meta["variants"].items():
        vdir = campaign_dir / variant
        truth = json.loads((vdir / "truth.json").read_text())
        streams = {s: _load_jsonl(vdir / f"{s}.jsonl") for s in ("audit", "ebpf")}
        rows, summary = [], {}
        for design in DESIGNS:
            if vmeta["sensors"].get(STREAM[design]) != "ok":
                summary[design] = {"available": False, "status": vmeta["sensors"].get(STREAM[design])}
                continue
            events = events_for(design, streams)
            drows = []
            for t in truth:
                rule, w = rules_by_id[t["rule_id"]], wit[t["rule_id"]]
                ev = events.get(t["child_pid"])
                fired = rule_matches(rule, ev)
                pred = contract.predict(rule, w, design, short_lived=(variant == "short"))
                drows.append({"rule_id": rule.rule_id, "design": design, "fired": fired, "predicted": pred,
                              "event_seen": ev is not None,
                              "reason": None if fired else root_cause(rule, w, ev, design, variant == "short")})
            rows += drows
            n, fired = len(drows), sum(r["fired"] for r in drows)
            conf = Counter((r["predicted"], r["fired"]) for r in drows)
            by_level, by_source = defaultdict(lambda: [0, 0]), defaultdict(lambda: [0, 0])
            for r in drows:
                rule = rules_by_id[r["rule_id"]]
                by_level[rule.level][0] += r["fired"]
                by_level[rule.level][1] += 1
                by_source[rule.source][0] += r["fired"]
                by_source[rule.source][1] += 1
            summary[design] = {
                "available": True, "rules": n, "fired": fired, "coverage": fired / n if n else None,
                "events_seen": sum(r["event_seen"] for r in drows),
                "reasons": dict(Counter(r["reason"].split(":")[0] for r in drows if r["reason"]).most_common()),
                "reasons_detail": dict(Counter(r["reason"] for r in drows if r["reason"]).most_common()),
                "by_level": {k: {"fired": v[0], "rules": v[1]} for k, v in by_level.items()},
                "by_source": {k: {"fired": v[0], "rules": v[1]} for k, v in by_source.items()},
                "techniques": _technique_coverage(drows, rules_by_id),
                "prediction": {"tp": conf[(True, True)], "fn": conf[(False, True)], "fp": conf[(True, False)],
                               "tn": conf[(False, False)],
                               "agreement": (conf[(True, True)] + conf[(False, False)]) / n if n else None},
            }
        out["variants"][variant] = {"summary": summary, "rows": rows,
                                    "witness_failures": vmeta.get("witness_failures", 0),
                                    "hooks_by_cpu": hooks_by_cpu(truth, streams["ebpf"]),
                                    "procfs_race": procfs_race(truth, streams["ebpf"])}
    # argument-capture caps (eBPF kernel argv from the raw hook, so record loss does not mix in)
    short = campaign_dir / "short"
    if (short / "ebpf.jsonl").exists() and meta["variants"].get("short", {}).get("sensors", {}).get("ebpf") == "ok":
        truth = json.loads((short / "truth.json").read_text())
        recs = _load_jsonl(short / "ebpf.jsonl")
        grid = []
        for a in CAP_ARGS:
            for ln in CAP_LEN:
                ev = ebpf_events(recs, "ebpf-raw", max_args=a, arg_len=ln)
                hit = sum(rule_matches(rules_by_id[t["rule_id"]], ev.get(t["child_pid"])) for t in truth)
                grid.append({"max_args": a, "arg_len": ln, "fired": hit, "rules": len(truth)})
        out["cap_sweep"] = grid
    return out


def hooks_by_cpu(truth: list[dict], ebpf: list[dict]) -> dict:
    """Per CPU the witness ran on: witnesses, and how many had an argv record from each eBPF hook."""
    if not ebpf:
        return {}
    hooks: dict[int, set] = defaultdict(set)
    for r in ebpf:
        if r["type"] == "args":
            hooks[r["pid"]].add(r.get("hook", "tp"))
    exec_cpu = {r["pid"]: r.get("cpu") for r in ebpf if r["type"] == "exec"}
    out: dict = {}
    for t in truth:
        cpu = t.get("cpu", exec_cpu.get(t["child_pid"]))
        row = out.setdefault(str(cpu), {"witnesses": 0, "tp": 0, "raw": 0})
        row["witnesses"] += 1
        for h in hooks.get(t["child_pid"], ()):
            row[h] += 1
    return dict(sorted(out.items(), key=lambda kv: (kv[0] == "None", kv[0].zfill(4))))


def _quantiles(xs: list[float]) -> dict | None:
    if not xs:
        return None
    xs = sorted(xs)

    def q(p: float) -> float:
        return round(xs[min(len(xs) - 1, int(p * len(xs)))], 1)
    return {"n": len(xs), "p50": q(0.5), "p90": q(0.9), "max": round(xs[-1], 1)}


def procfs_race(truth: list[dict], ebpf: list[dict]) -> dict:
    """Did user space read /proc of each witness before it exited? Latency = snapshot time - exec time (us)."""
    snap = {r["pid"]: r for r in ebpf if r["type"] == "exec" and r.get("procfs")}
    won, lost = [], []
    for t in truth:
        r = snap.get(t["child_pid"])
        if r is None:
            continue
        lat = (r["procfs"]["t"] - r["ts"]) * 1e6
        (won if r["procfs"].get("exe") else lost).append(lat)
    if not won and not lost:
        return {}
    return {"read": len(won), "missed": len(lost), "latency_us_read": _quantiles(won),
            "latency_us_missed": _quantiles(lost)}


def static_analysis(rules, witnesses: list[Witness]) -> dict:
    """Rule-level static verdicts per design (contract-aware synthesis) and rule defects.

    "Statically dead" means dead even in the design's best case (for /proc readers: the process is still
    alive when it is read), i.e. the rule can never fire through that design.
    """
    res = {"designs": {}, "defects": {}}
    for design in DESIGNS:
        dead = []
        for r in rules:
            w, _why = synthesize(r, accept=lambda ev, r=r, d=design: rule_matches(r, contract.apply(ev, d, False)),
                                 max_conjunctions=STATIC_BUDGET, dirs=IMAGE_DIRS[:1])
            if w is None:
                dead.append(r.rule_id)
        res["designs"][design] = {"statically_dead": dead, "rules": len(rules)}
    for r in rules:
        d = contract.defects(r)
        if d:
            res["defects"][r.rule_id] = d
    return res


def fields_summary(rules) -> dict:
    c = Counter(f for r in rules for f in r.fields)
    return {f: c.get(f, 0) for f in FIELDS}
