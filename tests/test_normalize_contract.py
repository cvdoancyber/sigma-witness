from sigmawitness import contract
from sigmawitness.campaign import extract
from sigmawitness.sensors.normalize import audit_events, audit_value, ebpf_events

from .conftest import rule_from_yaml


def _audit(serial, pid, ppid, exe, args, cwd="/", proctitle=None, auid="4294967295"):
    a = " ".join(f'a{i}="{x}"' if " " not in x else f"a{i}={x.encode().hex().upper()}" for i, x in enumerate(args))
    pt = proctitle if proctitle is not None else "\0".join(args).encode().hex().upper()
    return [
        {"type": "SYSCALL", "serial": serial, "ts": 1.0,
         "body": f'arch=c000003e syscall=59 success=yes exit=0 ppid={ppid} pid={pid} auid={auid} uid=0 '
                 f'gid=0 comm="{args[0][:15]}" exe="{exe}" key=(null)'},
        {"type": "EXECVE", "serial": serial, "ts": 1.0, "body": f"argc={len(args)} {a}"},
        {"type": "CWD", "serial": serial, "ts": 1.0, "body": f'cwd="{cwd}"'},
        {"type": "PROCTITLE", "serial": serial, "ts": 1.0, "body": f"proctitle={pt}"},
    ]


def test_audit_value_decoding():
    assert audit_value('"abc"') == "abc"
    assert audit_value("612062") == "a b"
    assert audit_value("(null)") is None


def test_audit_events_parent_and_proctitle():
    recs = _audit(10, 100, 1, "/usr/local/libexec/swit/wlaunch", ["wlaunch"]) + \
        _audit(11, 101, 100, "/usr/bin/curl", ["curl", "-A", "x y"], cwd="/tmp")
    ev = audit_events(recs)[101]
    assert ev["Image"] == "/usr/bin/curl"
    assert ev["CommandLine"] == "curl -A x y"
    assert ev["ParentImage"] == "/usr/local/libexec/swit/wlaunch"
    assert ev["CurrentDirectory"] == "/tmp" and ev["User"] == "root"
    pt = audit_events(recs, "proctitle")[101]
    assert pt["CommandLine"] == "curl -A x y"


def test_ebpf_designs_from_raw_records():
    recs = [
        {"type": "fork", "pid": 1, "tgid": 1, "child": 200, "ts": 0},
        {"type": "args", "pid": 200, "tgid": 200, "fname": "/p/launch", "args": ["launch"], "lens": [7],
         "arg_len": 256, "more": False, "ts": 0},
        {"type": "exec", "pid": 200, "tgid": 200, "old_pid": 200, "uid": 0, "gid": 0, "comm": "launch",
         "fname": "/p/launch", "ts": 0, "procfs": {"exe": "/p/launch", "argv": ["launch"]}},
        {"type": "fork", "pid": 200, "tgid": 200, "child": 201, "ts": 0},
        {"type": "args", "pid": 201, "tgid": 201, "fname": "/bin/dd", "args": ["dd", "if=/dev/zero", "of=" + "a" * 200],
         "lens": [3, 12, 204], "arg_len": 256, "more": False, "ts": 0},
        {"type": "exec", "pid": 201, "tgid": 201, "old_pid": 201, "uid": 0, "gid": 0, "comm": "dd",
         "fname": "/bin/dd", "ts": 0, "procfs": {"exe": None, "argv": None}},
    ]
    k = ebpf_events(recs, "ebpf-kernel")[201]
    assert k["Image"] == "/bin/dd" and k["ParentImage"] == "/p/launch"
    assert k["CommandLine"].endswith("of=" + "a" * 124)                  # 128-byte cap incl. NUL
    assert k["CurrentDirectory"] is None
    assert ebpf_events(recs, "ebpf-comm")[201]["Image"] == "dd"
    assert ebpf_events(recs, "ebpf-procfs")[201]["Image"] is None        # exited before /proc was read
    full = ebpf_events(recs, "ebpf-kernel", max_args=32, arg_len=256)[201]
    assert full["CommandLine"] == "dd if=/dev/zero of=" + "a" * 200


def test_ebpf_designs_take_argv_from_their_own_hook():
    recs = [
        {"type": "args", "hook": "raw", "pid": 300, "tgid": 300, "fname": "/bin/id", "args": ["id", "-u"],
         "lens": [3, 3], "arg_len": 256, "more": False, "ts": 0},
        {"type": "exec", "pid": 300, "tgid": 300, "old_pid": 300, "uid": 0, "gid": 0, "comm": "id",
         "fname": "/bin/id", "ts": 0},
    ]
    assert ebpf_events(recs, "ebpf-raw")[300]["CommandLine"] == "id -u"
    assert ebpf_events(recs, "ebpf-kernel")[300]["CommandLine"] is None     # the tracepoint record never came


def test_root_cause_separates_lost_records_from_missing_fields():
    from sigmawitness.evaluate import root_cause
    from sigmawitness.witness import Witness
    r = rule_from_yaml("""
title: t
logsource: {product: linux, category: process_creation}
detection:
  sel: {Image|endswith: /id, CommandLine|contains: ' -u', CurrentDirectory: /tmp}
  condition: sel
""")
    exp = {"Image": "/usr/bin/id", "CommandLine": "id -u", "ParentImage": "/usr/local/libexec/swit/wlaunch",
           "ParentCommandLine": "wlaunch", "CurrentDirectory": "/tmp", "User": "root", "LogonId": None}
    w = Witness(rule_id="t", image=exp["Image"], argv=["id", "-u"], parent_image=exp["ParentImage"],
                parent_argv=["wlaunch"], cwd="/tmp", uid=0, loginuid=None, expected=exp, conjunction=0)
    lost = dict(exp, CommandLine=None, CurrentDirectory=None)
    assert root_cause(r, w, lost, "ebpf-raw") == "record_lost:CommandLine"
    assert root_cause(r, w, dict(exp, CurrentDirectory=None), "ebpf-raw") == "unavailable:CurrentDirectory"
    assert root_cause(r, w, None, "ebpf-raw") == "event_missing"


def test_contract_apply():
    ev = {"Image": "/bin/dd", "CommandLine": "dd " + "x" * 200, "ParentImage": "/usr/sbin/sshd",
          "ParentCommandLine": "sshd", "CurrentDirectory": "/", "User": "root", "LogonId": None}
    a = contract.apply(ev, "audit-execve")
    assert a["Image"] == "/usr/bin/dd" and a["LogonId"] == "4294967295"
    assert len(contract.apply(ev, "audit-proctitle")["CommandLine"].encode()) == 128
    assert contract.apply(ev, "ebpf-comm")["Image"] == "dd"
    assert contract.apply(ev, "ebpf-procfs", short_lived=True)["Image"] is None
    assert contract.apply(ev, "ebpf-kernel")["CurrentDirectory"] is None


def test_defect_detection():
    r = rule_from_yaml("""
title: t
logsource: {product: linux, category: process_creation}
detection:
    sel: {ParentImage|endswith: '\\\\bash', CommandLine|contains: 'id'}
    condition: sel
""")
    assert any(d.startswith("windows_path_separator") for d in contract.defects(r))


def test_extract_keeps_only_witness_records():
    truth = [{"rule_id": "r", "launcher_pid": 10, "child_pid": 11}]
    audit = _audit(1, 10, 5, "/l", ["l"]) + _audit(2, 11, 10, "/x", ["x"]) + _audit(3, 99, 1, "/other", ["o"])
    ebpf = [{"type": "exec", "pid": 10, "tgid": 10, "procfs": {"parent_exe": "/driver", "parent_argv": ["d"]}},
            {"type": "exec", "pid": 99, "tgid": 99}, {"type": "fork", "pid": 5, "tgid": 5, "child": 10}]
    a, e = extract(audit, ebpf, truth)
    assert {r["serial"] for r in a} == {1, 2}
    assert len(e) == 2 and e[0]["procfs"]["parent_exe"] is None
