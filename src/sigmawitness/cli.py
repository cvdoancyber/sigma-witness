"""Command-line interface: ``swit``.

    swit synth     --sigma .cache/sigma --out results/witnesses.json
    swit campaign  --witnesses results/witnesses.json --out results/campaign      (root)
    swit evaluate  --sigma .cache/sigma --campaign results/campaign --out results
    swit report    --results results --sync-docs
    swit lint      --sigma .cache/sigma [--design ebpf-kernel]
    swit show      --sigma .cache/sigma --rule <id or title words>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEFAULT_SIGMA = ".cache/sigma"


def _rules(path: str):
    from .rules import load_rules
    if not Path(path, "rules").is_dir():
        sys.exit(f"no SigmaHQ checkout at {path} - run scripts/fetch_sigma.sh first")
    rules, skipped = load_rules(path)
    return rules, skipped


def _witnesses(path: str):
    from .witness import Witness
    data = json.loads(Path(path).read_text())
    return [Witness.from_dict(w) for w in data["witnesses"]]


def _cmd_synth(a) -> int:
    from .witness import synthesize
    rules, skipped = _rules(a.sigma)
    ws, failed = [], {}
    for r in rules:
        w, why = synthesize(r)
        if w:
            ws.append(w.to_dict())
        else:
            failed[r.rule_id] = why
    lock = json.loads(Path("data/sigma.lock").read_text()) if Path("data/sigma.lock").exists() else {}
    out = {"sigma_commit": lock.get("commit"), "rules": len(rules), "skipped": dict(skipped),
           "synthesised": len(ws), "failed": failed, "witnesses": ws}
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    rules_out = Path(a.out).with_name("rules.json")
    rules_out.write_text(json.dumps([{"rule_id": r.rule_id, "title": r.title, "level": r.level,
                                      "status": r.status, "source": r.source, "path": r.path,
                                      "techniques": r.techniques, "tactics": r.tactics, "fields": r.fields}
                                     for r in rules], indent=1, ensure_ascii=False) + "\n")
    print(f"{len(ws)}/{len(rules)} witnesses -> {a.out}", file=sys.stderr)
    return 0 if not failed else 1


def _cmd_campaign(a) -> int:
    from . import campaign
    ws = _witnesses(a.witnesses)
    if a.limit:
        ws = ws[:a.limit]
    variants = tuple(v for v in a.variants.split(",") if v)
    meta = campaign.run(ws, a.out, wexec=a.wexec, ebpf_obj=a.ebpf_object or None, variants=variants)
    print(json.dumps(meta["variants"], indent=1), file=sys.stderr)
    if a.require_sensors:
        bad = [f"{v}:{s}={st}" for v, m in meta["variants"].items() for s, st in m["sensors"].items() if st != "ok"]
        if bad or any(m["witness_failures"] for m in meta["variants"].values()):
            print("campaign incomplete: " + "; ".join(bad), file=sys.stderr)
            return 2
    return 0


def _cmd_evaluate(a) -> int:
    from .evaluate import evaluate, fields_summary, static_analysis
    rules, _ = _rules(a.sigma)
    ws = _witnesses(a.witnesses)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    static = static_analysis(rules, ws)
    static["fields"] = fields_summary(rules)
    (out / "static.json").write_text(json.dumps(static, indent=1) + "\n")
    if Path(a.campaign, "campaign.json").exists():
        res = evaluate(rules, ws, a.campaign)
        (out / "evaluation.json").write_text(json.dumps(res, indent=1) + "\n")
        for v, d in res["variants"].items():
            for design, s in d["summary"].items():
                if s.get("available"):
                    print(f"{v:5} {design:16} {s['fired']:3}/{s['rules']}  {s['reasons']}", file=sys.stderr)
    else:
        print(f"no campaign in {a.campaign}: static analysis only", file=sys.stderr)
    return 0


def _cmd_report(a) -> int:
    from .report import figures, results_md
    res = Path(a.results)
    figures.make_all(res, Path(a.figures))
    results_md.write(res, Path(a.doc), Path(a.figures))
    print(f"wrote {a.doc} and figures in {a.figures}", file=sys.stderr)
    if a.sync_docs:
        for p in results_md.sync_docs(res, Path(".")):
            print(f"updated result blocks in {p}", file=sys.stderr)
    return 0


def _cmd_lint(a) -> int:
    from . import contract
    from .evaluate import static_analysis
    from .witness import synthesize
    rules, _ = _rules(a.sigma)
    ws = [synthesize(r)[0] for r in rules]
    st = static_analysis(rules, [w for w in ws if w])
    designs = [a.design] if a.design else list(st["designs"])
    titles = {r.rule_id: r.title for r in rules}
    for d in designs:
        dead = st["designs"][d]["statically_dead"]
        print(f"[{d}] {len(dead)}/{len(rules)} rules can never fire  (contract: {contract.CONTRACTS[d]})")
        for rid in dead[:a.max]:
            print(f"    - {titles[rid]}  ({rid})")
    for rid, ds in st["defects"].items():
        print(f"[defect] {titles[rid]}: {', '.join(ds)}")
    return 0


def _cmd_show(a) -> int:
    from .witness import synthesize
    rules, _ = _rules(a.sigma)
    q = a.rule.lower()
    hits = [r for r in rules if r.rule_id == a.rule or q in r.title.lower()]
    for r in hits[:5]:
        w, why = synthesize(r)
        print(f"{r.title}  [{r.level}]  {r.path}")
        print(json.dumps(w.to_dict() if w else {"failed": why}, indent=1, ensure_ascii=False))
    return 0 if hits else 1


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="swit", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("synth", help="synthesise one witness per rule")
    s.add_argument("--sigma", default=DEFAULT_SIGMA)
    s.add_argument("--out", default="results/witnesses.json")
    s.set_defaults(fn=_cmd_synth)
    c = sub.add_parser("campaign", help="execute witnesses under the sensors (root)")
    c.add_argument("--witnesses", default="results/witnesses.json")
    c.add_argument("--out", default="results/campaign")
    c.add_argument("--wexec", default="stubs/wexec")
    c.add_argument("--ebpf-object", default="sensors/linux-ebpf/execwit.bpf.o")
    c.add_argument("--variants", default="short,long")
    c.add_argument("--limit", type=int, default=0)
    c.add_argument("--require-sensors", action="store_true")
    c.set_defaults(fn=_cmd_campaign)
    e = sub.add_parser("evaluate", help="score a campaign (and run the static analysis)")
    e.add_argument("--sigma", default=DEFAULT_SIGMA)
    e.add_argument("--witnesses", default="results/witnesses.json")
    e.add_argument("--campaign", default="results/campaign")
    e.add_argument("--out", default="results")
    e.set_defaults(fn=_cmd_evaluate)
    r = sub.add_parser("report", help="figures + docs/RESULTS.md")
    r.add_argument("--results", default="results")
    r.add_argument("--figures", default="docs/figures")
    r.add_argument("--doc", default="docs/RESULTS.md")
    r.add_argument("--sync-docs", action="store_true")
    r.set_defaults(fn=_cmd_report)
    lt = sub.add_parser("lint", help="rules a sensor design can never fire (static)")
    lt.add_argument("--sigma", default=DEFAULT_SIGMA)
    lt.add_argument("--design", default=None)
    lt.add_argument("--max", type=int, default=200)
    lt.set_defaults(fn=_cmd_lint)
    sh = sub.add_parser("show", help="print the witness of a rule")
    sh.add_argument("--sigma", default=DEFAULT_SIGMA)
    sh.add_argument("--rule", required=True)
    sh.set_defaults(fn=_cmd_show)
    a = p.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
