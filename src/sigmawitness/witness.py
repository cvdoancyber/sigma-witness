"""Synthesise an inert *witness execution* for a Sigma process_creation rule.

A witness is a process creation that satisfies the rule's detection logic at
the operating-system level - the right executable path, argument vector,
parent process, working directory and user - while running a stub that does
nothing (``stubs/stub.c`` exits immediately). Executing it exercises the whole
path kernel -> sensor -> normaliser -> rule without performing any behaviour.

Synthesis: the condition is put in disjunctive normal form; for each
conjunction the positive literals of every field are combined into one value
(prefix / ordered middle chunks / suffix for wildcard strings, a generated
sample for ``|re``), defaults are filled in, and the resulting *ideal event*
is accepted only if the rule (including its filters) matches it.
"""

from __future__ import annotations

import posixpath
import pwd
import re
from collections import defaultdict
from dataclasses import asdict, dataclass

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
    ConditionValueExpression,
)
from sigma.types import (
    SigmaBool,
    SigmaExists,
    SigmaExpansion,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

from . import regexgen
from .matcher import rule_matches

FIELDS = ("Image", "CommandLine", "ParentImage", "ParentCommandLine", "CurrentDirectory", "User", "LogonId")
PATH_FIELDS = ("Image", "ParentImage", "CurrentDirectory")
DEFAULT_PARENT = "/usr/local/libexec/swit/wlaunch"
DEFAULT_TOOL = "wtool"                      # argv[0] / basename used when a rule leaves the image free
FILLER = "x"                                # neutral argument appended instead of an empty last one
IMAGE_DIRS = ("/usr/local/bin", "/usr/bin", "/usr/local/sbin", "/usr/libexec/swit")
DEFAULT_CWD = "/"
# Top-level directories assumed present on any FHS system: a witness file is only
# placed below one of them, so synthesis does not depend on the host it runs on.
FHS_TOP = {"bin", "boot", "dev", "etc", "home", "lib", "lib64", "media", "mnt", "opt", "root", "run",
           "sbin", "srv", "tmp", "usr", "var"}
MAX_CONJUNCTIONS = 20000
UNREALISABLE_PREFIXES = ("/proc/", "/sys/", "/memfd:")


@dataclass
class Witness:
    rule_id: str
    image: str
    argv: list[str]
    parent_image: str
    parent_argv: list[str]
    cwd: str
    uid: int
    loginuid: int | None
    expected: dict          # ideal normalised event (Sigma field names)
    conjunction: int        # index of the DNF conjunction that produced it

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> Witness:
        return cls(**d)


# ----------------------------------------------------------------------------- DNF
def dnf(node, neg: bool = False) -> list[list[tuple]]:
    """Conjunctions of literals ``(field, value, negated)`` whose disjunction equals ``node``."""
    if isinstance(node, ConditionNOT):
        return dnf(node.args[0], not neg)
    if isinstance(node, (ConditionOR, ConditionAND)):
        disjunction = isinstance(node, ConditionOR) != neg            # De Morgan
        parts = [dnf(a, neg) for a in node.args]
        if disjunction:
            return [c for p in parts for c in p][:MAX_CONJUNCTIONS]
        out: list[list[tuple]] = [[]]
        for p in parts:
            out = [a + b for a in out for b in p][:MAX_CONJUNCTIONS]
        return out
    if isinstance(node, ConditionFieldEqualsValueExpression):
        vals = node.value.values if isinstance(node.value, SigmaExpansion) else [node.value]
        if neg:
            return [[(node.field, v, True) for v in vals]]
        return [[(node.field, v, False)] for v in vals]
    if isinstance(node, ConditionValueExpression):
        return [[("__keyword__", node.value, neg)]]
    raise TypeError(f"unsupported condition node {type(node).__name__}")


# ----------------------------------------------------------------------------- strings
@dataclass
class _Pattern:
    start: bool             # anchored at the start
    end: bool               # anchored at the end
    chunks: list[str]       # literal chunks in order, separated by '*'


def _pattern(s: SigmaString) -> _Pattern:
    parts = list(s.s)
    start = not (parts and parts[0] == SpecialChars.WILDCARD_MULTI)
    end = not (parts and parts[-1] == SpecialChars.WILDCARD_MULTI)
    chunks, cur = [], []
    for p in parts:
        if p == SpecialChars.WILDCARD_MULTI:
            if cur:
                chunks.append("".join(cur))
                cur = []
        elif p == SpecialChars.WILDCARD_SINGLE:
            cur.append("x")
        else:
            cur.append(p)
    if cur:
        chunks.append("".join(cur))
    return _Pattern(start, end, chunks)


def _smart_join(pieces: list[str]) -> str:
    """Join command-line pieces with one space, unless a piece already supplies the whitespace."""
    out = ""
    for p in pieces:
        if not out or not p:
            out += p
        elif out[-1] == " " and p[0] == " ":
            out += p[1:]                         # both pieces want a space here: share it
        elif out[-1].isspace() or p[0].isspace():
            out += p
        else:
            out += " " + p
    return out


def _realistic(cmd: str) -> str:
    """A trailing space would need an empty last argument: give it a filler argument instead."""
    return cmd + FILLER if cmd.endswith(" ") else cmd


def _combine(pats: list[_Pattern], seps: tuple[str, ...], cmdline: bool = False) -> list[str]:
    """Candidate values satisfying every wildcard pattern (several separator choices)."""
    exact = [p for p in pats if p.start and p.end and len(p.chunks) == 1]
    if exact:
        return [exact[0].chunks[0]]
    prefix, suffix, middles = "", "", []
    for p in pats:
        ch = list(p.chunks)
        if p.start and ch:
            head = ch.pop(0)
            longer, shorter = (head, prefix) if len(head) >= len(prefix) else (prefix, head)
            if not longer.lower().startswith(shorter.lower()):
                return []
            prefix = longer
        if p.end and ch:
            tail = ch.pop()
            longer, shorter = (tail, suffix) if len(tail) >= len(suffix) else (suffix, tail)
            if not longer.lower().endswith(shorter.lower()):
                return []
            suffix = longer
        middles.extend(ch)
    pieces = ([prefix] if prefix else []) + middles + ([suffix] if suffix else [])
    out = [_realistic(_smart_join(pieces)), _smart_join(pieces)] if cmdline else []
    for sep in seps:
        v = sep.join(pieces)
        if v not in out:
            out.append(v)
    return out


def _regex_value(v: SigmaRegularExpression, seed: int) -> str | None:
    flags = 0
    for flag in v.flags:
        flags |= SigmaRegularExpression.sigma_to_python_flags[flag]
    return regexgen.sample(str(v.regexp), flags, seed=seed)


def _solve_field(field: str, values: list, argv0: str | None, seed: int) -> list[str] | None:
    """Candidate values for one field from its positive literals (None = unsatisfiable)."""
    pats, regexes, fixed = [], [], []
    for v in values:
        if isinstance(v, SigmaString):
            pats.append(_pattern(v))
        elif isinstance(v, SigmaRegularExpression):
            regexes.append(v)
        elif isinstance(v, SigmaNumber):
            fixed.append(str(v.number))
        elif isinstance(v, SigmaBool):
            fixed.append(str(v.boolean).lower())
        elif isinstance(v, SigmaExists):
            if not v.exists:
                return None
        elif isinstance(v, SigmaNull):
            return None
        else:
            return None
    if fixed:
        return [fixed[0]] if all(f == fixed[0] for f in fixed) else None
    cmdline = field in ("CommandLine", "ParentCommandLine")
    seps = (" ", "", "/") if cmdline else ("", "/", " ")
    cands = _combine(pats, seps, cmdline) if pats else [""]
    if pats and not cands:
        return None
    if regexes:
        samples = [_regex_value(r, seed) for r in regexes]
        if any(s is None for s in samples):
            return None
        joiner = " " if cmdline else ""
        cands = [joiner.join([c] + samples).strip(joiner) if c else joiner.join(samples) for c in cands] + \
                [joiner.join(samples + [c]) if c else joiner.join(samples) for c in cands]
    if cmdline and argv0:
        anchored = any(p.start and p.chunks for p in pats)
        if not anchored:                         # give the command line a natural argv[0]
            cands = [_smart_join([argv0, c]) if c else argv0 for c in cands] + cands
    if cmdline:   # prefer forms without empty arguments; the raw forms stay as fallbacks
        cands = list(dict.fromkeys([_realistic(re.sub(" {2,}", " ", c)) for c in cands] + cands))
    return cands


def placeable(path: str) -> bool:
    """Can a witness file be placed at ``path`` (below a standard top-level directory)?"""
    parts = path.split("/")
    return path.startswith("/") and len(parts) >= 3 and parts[1] in FHS_TOP and parts[-1] != ""


def _path_candidates(value: str | None, default_dir: str) -> list[str | None]:
    """Absolute, normalised paths for a solved path value; placeable ones first."""
    if not value:
        return [None]
    if value.endswith("/"):
        value += DEFAULT_TOOL
    natural = posixpath.normpath(value) if value.startswith("/") else None
    prefixed = posixpath.normpath(f"{default_dir}/{value.lstrip('/')}")
    cands = [c for c in (natural, prefixed) if c]
    return sorted(dict.fromkeys(cands), key=lambda c: not placeable(c))


def _argv0_image(cmd: str, default_dir: str) -> str:
    tok = cmd.split(" ")[0]
    if tok.startswith("/") and not tok.endswith("/") and placeable(posixpath.normpath(tok)):
        return posixpath.normpath(tok)
    if re.fullmatch(r"[\w.+-]{1,64}", tok or ""):
        return f"{default_dir}/{tok}"
    return f"{default_dir}/{DEFAULT_TOOL}"


def _uid(user: str | None) -> int | None:
    if user is None:
        return 0
    try:
        return pwd.getpwnam(user).pw_uid
    except KeyError:
        return None


# ----------------------------------------------------------------------------- synthesis
def _try_conjunction(rule, conj: list[tuple], seed: int, accept=None, dirs=IMAGE_DIRS):
    pos: dict[str, list] = defaultdict(list)
    for f, v, negated in conj:
        if f == "__keyword__":
            return None, "keyword_search"
        if f not in FIELDS:
            return None, f"unsupported_field:{f}"
        if not negated:
            pos[f].append(v)
    for default_dir in dirs:
        solved: dict[str, list[str]] = {}
        for f in ("Image", "ParentImage", "CurrentDirectory", "User", "LogonId"):
            if f in pos:
                c = _solve_field(f, pos[f], None, seed)
                if c is None:
                    return None, "unsatisfiable"
                solved[f] = c
        images = [c for v in solved.get("Image", [None]) for c in _path_candidates(v, default_dir)]
        parents = [c for v in solved.get("ParentImage", [None]) for c in _path_candidates(v, default_dir)]
        for image in images:
            for parent in parents:
                for ev in _complete(rule, pos, solved, image, parent, default_dir, seed):
                    if rule_matches(rule, ev) and (accept is None or accept(ev)) and _realisable(ev) is None:
                        return ev, None
    return None, "filters_or_conflict"


def _complete(rule, pos, solved, image, parent, default_dir, seed):
    """Yield ideal events built from the solved field candidates and defaults."""
    cmd_cands = _solve_field("CommandLine", pos["CommandLine"], posixpath.basename(image) if image else DEFAULT_TOOL,
                             seed) if "CommandLine" in pos else [None]
    pcmd_cands = _solve_field("ParentCommandLine", pos["ParentCommandLine"],
                              posixpath.basename(parent) if parent else None,
                              seed) if "ParentCommandLine" in pos else [None]
    if cmd_cands is None or pcmd_cands is None:
        return
    for cmd in cmd_cands:
        img = image or (_argv0_image(cmd, default_dir) if cmd else f"{default_dir}/wtool")
        cmd = cmd if cmd is not None else posixpath.basename(img)
        for pcmd in pcmd_cands:
            par = parent or (_argv0_image(pcmd, default_dir) if pcmd else DEFAULT_PARENT)
            pcmd = pcmd if pcmd is not None else posixpath.basename(par)
            cwd = posixpath.normpath("/" + solved["CurrentDirectory"][0].lstrip("/")) \
                if "CurrentDirectory" in solved else DEFAULT_CWD
            user = solved["User"][0] if "User" in solved else "root"
            logon = solved["LogonId"][0] if "LogonId" in solved else None
            yield {"Image": img, "CommandLine": cmd, "ParentImage": par, "ParentCommandLine": pcmd,
                   "CurrentDirectory": cwd, "User": user, "LogonId": logon}


def _realisable(ev: dict) -> str | None:
    for f in ("Image", "ParentImage"):
        if ev[f].startswith(UNREALISABLE_PREFIXES) or not placeable(ev[f]):
            return f"unrealisable_path:{f}"
    if ev["CurrentDirectory"].startswith(UNREALISABLE_PREFIXES):
        return "unrealisable_path:CurrentDirectory"
    if _uid(ev["User"]) is None:
        return "unknown_user"
    if ev["LogonId"] is not None:
        try:
            int(ev["LogonId"], 0)
        except ValueError:
            return "bad_logonid"
    return None


def synthesize(rule, seed: int = 0, accept=None, max_conjunctions: int | None = None,
               dirs=IMAGE_DIRS) -> tuple[Witness | None, str]:
    """Return (witness, "ok") or (None, reason).

    ``accept`` optionally adds a condition the ideal event must meet (used for
    contract-aware synthesis: "does any witness survive this sensor design?").
    """
    reasons = []
    for cond in rule.conditions:
        try:
            conjs = dnf(cond)
        except TypeError:
            return None, "unsupported_condition"
        for i, conj in enumerate(conjs[:max_conjunctions]):
            ev, why = _try_conjunction(rule, conj, seed, accept, dirs)
            if ev is None:
                reasons.append(why)
                continue
            bad = _realisable(ev)
            if bad:
                reasons.append(bad)
                continue
            return Witness(
                rule_id=rule.rule_id, image=ev["Image"], argv=ev["CommandLine"].split(" "),
                parent_image=ev["ParentImage"], parent_argv=ev["ParentCommandLine"].split(" "),
                cwd=ev["CurrentDirectory"], uid=_uid(ev["User"]),
                loginuid=int(ev["LogonId"], 0) if ev["LogonId"] is not None else None,
                expected=ev, conjunction=i), "ok"
    # most specific reason wins
    for key in ("unsupported_field", "keyword_search", "unrealisable_path", "unknown_user"):
        hit = next((r for r in reasons if r and r.startswith(key)), None)
        if hit:
            return None, hit
    return None, reasons[0] if reasons else "no_conjunction"
