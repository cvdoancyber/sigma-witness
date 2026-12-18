"""Load the Linux ``process_creation`` Sigma corpus (SigmaHQ) with pySigma.

The corpus is every rule whose logsource is ``product: linux`` /
``category: process_creation`` in the three SigmaHQ rule sets: core rules,
threat-hunting rules and emerging-threat rules. The SigmaHQ checkout itself is
not vendored; ``scripts/fetch_sigma.sh`` clones it at the commit pinned in
``data/sigma.lock``.
"""

from __future__ import annotations

import re
import warnings
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from sigma.rule import SigmaRule
from sigma.types import SigmaExpansion, SigmaString

warnings.filterwarnings("ignore", category=UserWarning, module="sigma")

_TECH = re.compile(r"^t\d{4}(\.\d{3})?$")
LEVELS = ("informational", "low", "medium", "high", "critical")


@dataclass
class Rule:
    rule_id: str
    title: str
    level: str
    status: str
    techniques: list[str]
    tactics: list[str]
    source: str              # core | hunting | emerging
    path: str                # relative to the SigmaHQ checkout
    fields: list[str]        # fields referenced by the detection
    conditions: list         # pySigma parsed condition trees


def iter_leaves(node):
    stack = [node]
    while stack:
        n = stack.pop()
        if hasattr(n, "args"):
            stack.extend(n.args)
        else:
            yield n


def _has_placeholder(node) -> bool:
    for leaf in iter_leaves(node):
        v = getattr(leaf, "value", None)
        for x in (v.values if isinstance(v, SigmaExpansion) else [v]):
            if isinstance(x, SigmaString) and x.contains_placeholder():
                return True
    return False


def corpus_files(root: str | Path) -> list[Path]:
    """All Linux process_creation rule files of a SigmaHQ checkout, in a stable order."""
    root = Path(root)
    files = sorted((root / "rules" / "linux" / "process_creation").glob("*.yml"))
    files += sorted((root / "rules-threat-hunting" / "linux" / "process_creation").glob("*.yml"))
    for f in sorted((root / "rules-emerging-threats").rglob("*.yml")):
        text = f.read_text(encoding="utf-8")
        if re.search(r"^\s*product:\s*linux\s*$", text, re.M) and \
                re.search(r"^\s*category:\s*process_creation\s*$", text, re.M):
            files.append(f)
    return files


def _source(rel: str) -> str:
    if rel.startswith("rules-threat-hunting"):
        return "hunting"
    if rel.startswith("rules-emerging-threats"):
        return "emerging"
    return "core"


def load_rules(root: str | Path) -> tuple[list[Rule], Counter]:
    """Parse the corpus. Returns (rules, counter of skipped files by reason)."""
    root = Path(root)
    rules: list[Rule] = []
    skipped: Counter = Counter()
    seen: set[str] = set()
    for f in corpus_files(root):
        rel = f.relative_to(root).as_posix()
        try:
            r = SigmaRule.from_yaml(f.read_text(encoding="utf-8"))
            conds = [pc.parsed for pc in r.detection.parsed_condition]
        except Exception:                       # malformed or unsupported rule
            skipped["parse_error"] += 1
            continue
        if (r.logsource.product, r.logsource.category) != ("linux", "process_creation"):
            skipped["other_logsource"] += 1
            continue
        if any(_has_placeholder(c) for c in conds):
            skipped["placeholder"] += 1
            continue
        rid = str(r.id or f.stem)
        if rid in seen:
            skipped["duplicate"] += 1
            continue
        seen.add(rid)
        techniques, tactics = [], []
        for t in r.tags or []:
            if t.namespace != "attack":
                continue
            name = t.name.lower()
            if _TECH.match(name):
                techniques.append(name.upper())
            elif not re.match(r"^[gs]\d{4}$", name):
                tactics.append(name.replace("-", "_"))
        fields = sorted({leaf.field for c in conds for leaf in iter_leaves(c)
                         if getattr(leaf, "field", None)})
        rules.append(Rule(
            rule_id=rid, title=r.title, level=str(r.level or "medium").split(".")[-1].lower(),
            status=str(r.status or "experimental").split(".")[-1].lower(),
            techniques=sorted(set(techniques)), tactics=sorted(set(tactics)), source=_source(rel),
            path=rel, fields=fields, conditions=conds))
    return rules, skipped
