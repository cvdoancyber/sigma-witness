"""Evaluate a Sigma rule on one normalised process-creation event.

Semantics follow the Sigma specification as implemented by the common SIEM
backends: string values are case-insensitive and may contain ``*`` / ``?``
wildcards (the ``contains`` / ``startswith`` / ``endswith`` modifiers are
already expanded into wildcards by pySigma), ``|re`` values are unanchored
regular expressions, ``|all`` lists are conjunctions, and a field that the
event does not carry never matches a value (so ``not field: value`` holds).
"""

from __future__ import annotations

import ipaddress
import re
from functools import lru_cache

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)


def string_pattern(s: SigmaString) -> str:
    """Regex source (anchored, DOTALL) for a Sigma string with wildcards."""
    out = []
    for p in s.s:
        if p == SpecialChars.WILDCARD_MULTI:
            out.append(".*")
        elif p == SpecialChars.WILDCARD_SINGLE:
            out.append(".")
        elif isinstance(p, str):
            out.append(re.escape(p))
        else:                                   # placeholders are filtered out at load time
            raise ValueError(f"unsupported string part {p!r}")
    return "^" + "".join(out) + "$"


@lru_cache(maxsize=65536)
def _compiled(pattern: str, flags: int) -> re.Pattern:
    return re.compile(pattern, flags)


def _sigma_regex(value: SigmaRegularExpression) -> re.Pattern:
    flags = 0
    for flag in value.flags:
        flags |= SigmaRegularExpression.sigma_to_python_flags[flag]
    return _compiled(str(value.regexp), flags)


def value_matches(value, v: str | None) -> bool:
    """Does one Sigma value match the event field value ``v`` (None = absent)?"""
    if isinstance(value, SigmaExpansion):
        return any(value_matches(x, v) for x in value.values)
    if isinstance(value, SigmaNull):
        return v is None or v == ""
    if isinstance(value, SigmaExists):
        return (v is not None) == value.exists
    if v is None:
        return False
    if isinstance(value, SigmaString):
        flags = re.DOTALL | (0 if isinstance(value, SigmaCasedString) else re.IGNORECASE)
        return _compiled(string_pattern(value), flags).match(v) is not None
    if isinstance(value, SigmaRegularExpression):
        return _sigma_regex(value).search(v) is not None
    if isinstance(value, SigmaNumber):
        try:
            return int(str(v).strip(), 0) == int(value.number)
        except ValueError:
            return str(v).strip() == str(value.number)
    if isinstance(value, SigmaBool):
        return str(v).strip().lower() == str(value.boolean).lower()
    if isinstance(value, SigmaCIDRExpression):
        try:
            return ipaddress.ip_address(v) in value.network
        except ValueError:
            return False
    return str(value) == v


def evaluate(node, event: dict) -> bool:
    if isinstance(node, ConditionOR):
        return any(evaluate(a, event) for a in node.args)
    if isinstance(node, ConditionAND):
        return all(evaluate(a, event) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not evaluate(node.args[0], event)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return value_matches(node.value, event.get(node.field))
    if isinstance(node, ConditionValueExpression):           # keyword search
        return any(value_matches(node.value, str(x)) for x in event.values() if x is not None)
    raise TypeError(f"unsupported condition node {type(node).__name__}")


def rule_matches(rule, event: dict | None) -> bool:
    if event is None:
        return False
    return any(evaluate(c, event) for c in rule.conditions)
