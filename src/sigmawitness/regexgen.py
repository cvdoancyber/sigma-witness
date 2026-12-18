"""Generate a short string that a regular expression matches (for ``|re`` values).

Walks the parse tree of Python's own regex parser, so it handles the dialect
Sigma regexes are written in: literals, classes, categories, alternation,
groups, back-references and bounded/unbounded repeats. Look-arounds and
anchors are not generated directly; every sample is checked with
``re.search`` and several randomised attempts are made.
"""

from __future__ import annotations

import random
import re
import re._parser as sre_parse  # Python >= 3.11
import string

_POOL = string.ascii_lowercase + string.digits + "_-./ " + string.ascii_uppercase


def _cat_char(cat: str, rng: random.Random) -> str:
    return {
        "CATEGORY_DIGIT": rng.choice("0123456789"),
        "CATEGORY_NOT_DIGIT": rng.choice("abcxyz"),
        "CATEGORY_WORD": rng.choice("abcxyz09_"),
        "CATEGORY_NOT_WORD": rng.choice(" -./"),
        "CATEGORY_SPACE": " ",
        "CATEGORY_NOT_SPACE": rng.choice("abcxyz09"),
    }.get(cat, "a")


def _in_char(items, rng: random.Random, first: bool) -> str:
    negate = any(op.name == "NEGATE" for op, _ in items)
    allowed: list[str] = []
    for op, av in items:
        if op.name == "LITERAL":
            allowed.append(chr(av))
        elif op.name == "RANGE":
            lo, hi = av
            allowed.extend(chr(c) for c in range(lo, min(hi, lo + 60) + 1))
        elif op.name == "CATEGORY":
            allowed.append(_cat_char(av.name, rng))
    if negate:
        cands = [c for c in _POOL if c not in allowed]
        return cands[0] if first else rng.choice(cands)
    if not allowed:
        return "a"
    return allowed[0] if first else rng.choice(allowed)


def _gen(tokens, rng: random.Random, first: bool, groups: dict) -> str:
    out = []
    for op, av in tokens:
        name = op.name
        if name == "LITERAL":
            out.append(chr(av))
        elif name == "NOT_LITERAL":
            out.append("a" if chr(av) != "a" else "b")
        elif name == "ANY":
            out.append("a")
        elif name == "IN":
            out.append(_in_char(av, rng, first))
        elif name == "CATEGORY":
            out.append(_cat_char(av.name, rng))
        elif name == "BRANCH":
            branches = av[1]
            out.append(_gen(branches[0] if first else rng.choice(branches), rng, first, groups))
        elif name == "SUBPATTERN":
            gid, _add, _del, sub = av
            text = _gen(sub, rng, first, groups)
            if gid is not None:
                groups[gid] = text
            out.append(text)
        elif name in ("MAX_REPEAT", "MIN_REPEAT", "POSSESSIVE_REPEAT"):
            lo, hi, sub = av
            hi = lo + 3 if hi == sre_parse.MAXREPEAT else hi
            n = max(lo, 1) if first else rng.randint(lo, max(lo, min(hi, lo + 3)))
            n = min(n, hi)
            out.extend(_gen(sub, rng, first, groups) for _ in range(n))
        elif name == "GROUPREF":
            out.append(groups.get(av, ""))
        elif name == "ATOMIC_GROUP":
            out.append(_gen(av, rng, first, groups))
        # AT (anchors), ASSERT, ASSERT_NOT, GROUPREF_EXISTS: nothing emitted
    return "".join(out)


def sample(pattern: str, flags: int = 0, tries: int = 64, seed: int = 0) -> str | None:
    """A string ``s`` with ``re.search(pattern, s)``, or None if none was found."""
    try:
        parsed = sre_parse.parse(pattern, flags)
        rx = re.compile(pattern, flags)
    except re.error:
        return None
    rng = random.Random(seed)
    for i in range(tries):
        s = _gen(parsed, rng, i == 0, {})
        if rx.search(s):
            return s
    return None
