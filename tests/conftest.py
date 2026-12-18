import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SIGMA = Path(os.environ.get("SIGMA_DIR", ROOT / ".cache" / "sigma"))


@pytest.fixture(scope="session")
def corpus():
    if not (SIGMA / "rules").is_dir():
        pytest.skip("SigmaHQ checkout missing: run scripts/fetch_sigma.sh")
    from sigmawitness.rules import load_rules
    rules, _ = load_rules(SIGMA)
    return rules


def rule_from_yaml(text: str):
    """A Rule object from an inline Sigma YAML document."""
    from sigma.rule import SigmaRule

    from sigmawitness.rules import Rule, iter_leaves
    r = SigmaRule.from_yaml(text)
    conds = [pc.parsed for pc in r.detection.parsed_condition]
    fields = sorted({leaf.field for c in conds for leaf in iter_leaves(c) if getattr(leaf, "field", None)})
    return Rule(rule_id=str(r.id or "test"), title=r.title, level="medium", status="test", techniques=[],
                tactics=[], source="core", path="inline", fields=fields, conditions=conds)
