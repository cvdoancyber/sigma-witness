"""Field contracts: what each sensor design delivers for each Sigma field - and static predictions.

A contract is applied to an *ideal* event (the witness's expected Sigma
fields) to obtain the event the design is expected to produce. Evaluating the
rule on that transformed event predicts, without any kernel, whether the
witness will fire under the design. Contract-aware synthesis goes further and
asks whether *any* witness of a rule can survive the contract: if none can,
the rule is statically dead for that design.

The contracts encode documented behaviour: audit reports the executable path
with symbolic links resolved (on merged-/usr systems ``/bin/x`` becomes
``/usr/bin/x``) and keeps at most 128 bytes of PROCTITLE; the eBPF kernel
design copies at most 20 arguments of 128 bytes (bcc execsnoop's defaults);
the procfs design loses every field of a process that has already exited;
the task name is the executable's basename cut to 15 characters.
"""

from __future__ import annotations

import posixpath
import re

from .matcher import rule_matches
from .sensors.normalize import BCC_ARG_LEN, BCC_MAX_ARGS, PROCTITLE_MAX
from .witness import FIELDS, PATH_FIELDS

USRMERGE = (("/bin/", "/usr/bin/"), ("/sbin/", "/usr/sbin/"), ("/lib/", "/usr/lib/"), ("/lib64/", "/usr/lib64/"))

CONTRACTS = {
    "audit-execve": {"Image": "canonical path", "CommandLine": "full argv", "ParentImage": "canonical path",
                     "ParentCommandLine": "full argv", "CurrentDirectory": "yes", "User": "yes",
                     "LogonId": "auid"},
    "audit-proctitle": {"Image": "canonical path", "CommandLine": f"first {PROCTITLE_MAX} bytes",
                        "ParentImage": "canonical path", "ParentCommandLine": f"first {PROCTITLE_MAX} bytes",
                        "CurrentDirectory": "yes", "User": "yes", "LogonId": "auid"},
    "ebpf-kernel": {"Image": "path as invoked", "CommandLine": f"{BCC_MAX_ARGS} args x {BCC_ARG_LEN - 1} chars",
                    "ParentImage": "path as invoked", "ParentCommandLine": f"{BCC_MAX_ARGS} args x "
                    f"{BCC_ARG_LEN - 1} chars", "CurrentDirectory": None, "User": "yes", "LogonId": None},
    "ebpf-procfs": {f: "read from /proc after exec (lost if the process has exited)" for f in FIELDS},
    "ebpf-comm": {"Image": "task name (basename, 15 chars)", "CommandLine": None,
                  "ParentImage": "task name (basename, 15 chars)", "ParentCommandLine": None,
                  "CurrentDirectory": None, "User": "yes", "LogonId": None},
}
CONTRACTS["ebpf-raw"] = CONTRACTS["ebpf-kernel"]   # same documented behaviour; only the kernel hook differs


def canonical(path: str | None) -> str | None:
    if path is None:
        return None
    for old, new in USRMERGE:
        if path.startswith(old):
            return new + path[len(old):]
    return path


def _argv_capped(cmd: str | None, max_args: int, arg_len: int) -> str | None:
    if cmd is None:
        return None
    return " ".join(a[:arg_len - 1] for a in cmd.split(" ")[:max_args])


def _proctitle(cmd: str | None) -> str | None:
    """PROCTITLE as normalised: the first 128 bytes of the NUL-separated argument area."""
    if cmd is None:
        return None
    area = cmd.encode("utf-8", "surrogateescape") + b" "          # NUL terminator of the last argument
    if len(area) <= PROCTITLE_MAX:
        return cmd
    return area[:PROCTITLE_MAX].decode("utf-8", "surrogateescape")


def _task_name(path: str | None) -> str | None:
    return posixpath.basename(path)[:15] if path else None


def apply(ev: dict, design: str, short_lived: bool = True, max_args: int = BCC_MAX_ARGS,
          arg_len: int = BCC_ARG_LEN) -> dict:
    """The event ``design`` is expected to produce for a process whose true fields are ``ev``."""
    out = dict(ev)
    if design in ("audit-execve", "audit-proctitle"):
        out["Image"], out["ParentImage"] = canonical(ev["Image"]), canonical(ev["ParentImage"])
        if design == "audit-proctitle":
            out["CommandLine"], out["ParentCommandLine"] = _proctitle(ev["CommandLine"]), \
                _proctitle(ev["ParentCommandLine"])
    elif design in ("ebpf-kernel", "ebpf-raw"):
        out["CommandLine"] = _argv_capped(ev["CommandLine"], max_args, arg_len)
        out["ParentCommandLine"] = _argv_capped(ev["ParentCommandLine"], max_args, arg_len)
        out["CurrentDirectory"] = out["LogonId"] = None
    elif design == "ebpf-procfs":
        if short_lived:
            out = {f: None for f in FIELDS}
        else:
            out["Image"], out["ParentImage"] = canonical(ev["Image"]), canonical(ev["ParentImage"])
            if out.get("LogonId") is None:
                out["LogonId"] = "4294967295"
    elif design == "ebpf-comm":
        out = {f: None for f in FIELDS}
        out["Image"], out["ParentImage"] = _task_name(ev["Image"]), _task_name(ev["ParentImage"])
        out["User"] = ev["User"]
    else:
        raise ValueError(design)
    if design.startswith("audit") and out.get("LogonId") is None:
        out["LogonId"] = "4294967295"           # unset login uid, as the kernel reports it
    return out


def predict(rule, witness, design: str, short_lived: bool = True) -> bool:
    return rule_matches(rule, apply(witness.expected, design, short_lived))


# ----------------------------------------------------------------------------- rule defects
_WIN_SEP = re.compile(r"\\[A-Za-z]")


def defects(rule) -> list[str]:
    """Values that cannot occur on Linux (e.g. Windows path separators in path fields)."""
    from .rules import iter_leaves
    out = []
    for cond in rule.conditions:
        for leaf in iter_leaves(cond):
            field = getattr(leaf, "field", None)
            if field not in PATH_FIELDS:
                continue
            vals = getattr(leaf.value, "values", [leaf.value])
            for v in vals:
                text = str(v)
                if _WIN_SEP.search(text) and "/" not in text:
                    out.append(f"windows_path_separator:{field}={text}")
                if re.search(r"\.exe\b", text, re.I):
                    out.append(f"windows_executable:{field}={text}")
    return sorted(set(out))
