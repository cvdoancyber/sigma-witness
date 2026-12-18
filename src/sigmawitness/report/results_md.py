"""Generate docs/RESULTS.md (and the result blocks of README / proposal) from results/*.json."""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

from ..contract import CONTRACTS
from .figures import CAUSE_VI, DESIGN_VI, VARIANT_VI

LEVEL_VI = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "info"}
SOURCE_VI = {"core": "luật chính (rules/)", "hunting": "săn tìm (rules-threat-hunting/)",
             "emerging": "mối đe doạ mới (rules-emerging-threats/)"}
STALE_PROCTITLE = "proctitle_stale_after_loginuid"
TP_HOOK_SKIPPED = "syscall_tracepoint_bpf_skipped"
PROCFS_IN_TIME = "procfs_read_before_exit"
HOOK_VI = {"tp": "tracepoint `syscalls:sys_enter_execve[at]`", "raw": "raw tracepoint `raw_syscalls:sys_enter`"}
REGRESSION_URL = "https://patchew.org/linux/20260816133101.83109-1-admin@ptr1337.dev/"


def _load(results: Path, name: str):
    p = results / name
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def _pct(x: float | None, d: int = 0) -> str:
    return "–" if x is None else f"{100 * x:.{d}f}%"


def _designs(ev: dict) -> list[str]:
    s = ev["variants"]["short"]["summary"]
    return [d for d in DESIGN_VI if s.get(d, {}).get("available")]


def explain(row: dict, wit: dict) -> str:
    """Name a discrepancy between the static prediction and the kernel measurement."""
    w = wit[row["rule_id"]]
    if row["design"] == "audit-proctitle" and w.get("loginuid") is not None and \
            (row["reason"] or "").startswith("value_differs:CommandLine"):
        return STALE_PROCTITLE
    if row["design"] == "ebpf-kernel" and (row["reason"] or "").startswith("record_lost:"):
        return TP_HOOK_SKIPPED
    if row["design"] == "ebpf-procfs" and row["fired"] and not row["predicted"]:
        return PROCFS_IN_TIME
    return row["reason"] or "fired"


def hook_totals(ev: dict, variant: str = "short") -> dict | None:
    """Witnesses and argv records per eBPF hook, and the CPUs on which the tracepoint hook delivered."""
    by_cpu = ev["variants"].get(variant, {}).get("hooks_by_cpu") or {}
    if not by_cpu:
        return None
    return {"witnesses": sum(r["witnesses"] for r in by_cpu.values()), "tp": sum(r["tp"] for r in by_cpu.values()),
            "raw": sum(r["raw"] for r in by_cpu.values()), "cpus": len(by_cpu),
            "tp_cpus": [c for c, r in by_cpu.items() if r["tp"]]}


def kernel_findings(ev: dict, wits: dict) -> list[str]:
    """Kernel behaviour the field contracts do not describe, found by the measurement (Markdown bullets)."""
    lines: list[str] = []
    disc = [r for r in ev["variants"]["short"]["rows"] if r["predicted"] and not r["fired"]]
    stale = [r for r in disc if explain(r, wits["by_id"]) == STALE_PROCTITLE]
    if stale:
        lines.append(f"- Phép đo động phát hiện hành vi mà hợp đồng không mô tả: **PROCTITLE bị cũ** ở {len(stale)} "
                     "nhân chứng có đặt login uid (như pam_loginuid khi đăng nhập SSH) – kernel ghi dòng lệnh "
                     "của tiến trình *trước* execve, nên luật dựa trên PROCTITLE không kích hoạt "
                     "(audit-kernel issue #170).")
    ht = hook_totals(ev)
    if ht and ht["tp"] < ht["raw"]:
        lost = sum(1 for r in disc if explain(r, wits["by_id"]) == TP_HOOK_SKIPPED)
        lines.append(f"- **Hook tracepoint syscall bị bỏ qua trên kernel này:** cảm biến eBPF đọc argv qua "
                     f"{HOOK_VI['tp']} chỉ nhận argv của {ht['tp']}/{ht['witnesses']} nhân chứng (chỉ trên CPU "
                     f"{', '.join(ht['tp_cpus']) or '–'} trong {ht['cpus']} CPU), còn {HOOK_VI['raw']} nhận "
                     f"{ht['raw']}/{ht['witnesses']}. Hệ quả: {lost} luật đáng lẽ kích hoạt theo hợp đồng lại im "
                     "lặng, không có lỗi nào được báo. Hành vi khớp với lỗi backport `be94a3a77e7e` trong "
                     "`perf_syscall_enter()` đã được báo cáo cho kernel 7.0/7.1 (chi tiết: `docs/RESULTS.md`, mục 6).")
    return lines


def summary_lines(ev: dict, static: dict, wits: dict) -> list[str]:
    if not ev:
        return []
    s, lg = ev["variants"]["short"]["summary"], ev["variants"].get("long", {}).get("summary", {})
    n = ev["campaign"]["witnesses"]
    best = max(_designs(ev), key=lambda d: s[d]["fired"])
    lines = [f"- **{wits['synthesised']}/{wits['rules']} luật** Linux `process_creation` của SigmaHQ có thực thi "
             f"nhân chứng vô hại; mỗi nhân chứng được chạy thật trên kernel {ev['campaign']['kernel']} trong khi "
             "các cảm biến ghi lại."]
    parts = []
    for d in _designs(ev):
        txt = f"{DESIGN_VI[d]} {s[d]['fired']}/{n}"
        if d in lg and lg[d].get("available") and lg[d]["fired"] != s[d]["fired"]:
            txt += f" ({lg[d]['fired']}/{n} nếu tiến trình sống 1,5 s)"
        parts.append(txt)
    lines.append("- **Độ phủ thực khác xa nhau giữa các thiết kế cảm biến** dù cùng một bộ luật: " + "; ".join(parts)
                 + f". Thiết kế tốt nhất là {DESIGN_VI[best]}.")
    dead_static = {d: len(v["statically_dead"]) for d, v in static["designs"].items()}
    agree = {d: s[d]["prediction"]["agreement"] for d in _designs(ev)}
    good = [a for a in agree.values() if a >= 0.9]
    off = {d: a for d, a in agree.items() if a < 0.9}
    why_off = {"ebpf-procfs": "hợp đồng lấy trường hợp xấu nhất – tiến trình đã thoát – còn thực tế bộ đọc /proc "
                              "thường đọc kịp",
               "ebpf-kernel": "bản ghi argv của hook tracepoint bị mất"}
    txt = (f"- **Linter tĩnh \"hợp đồng trường\"** dự đoán đúng kết quả đo trên kernel ở "
           f"{_pct(min(good))}–{_pct(max(good))} số luật" if good else "- **Linter tĩnh \"hợp đồng trường\"**")
    if off:
        txt += (" với các thiết kế còn lại; lệch ở " if good else " lệch ở ") + "; ".join(
            f"{DESIGN_VI[d]} ({_pct(a)}: {why_off.get(d, 'xem mục 5')})" for d, a in off.items())
    lines.append(txt + ". Số luật *không bao giờ* kích hoạt được theo hợp đồng: "
                 + ", ".join(f"{DESIGN_VI[d]} {k}" for d, k in dead_static.items()) + ".")
    lines += kernel_findings(ev, wits)
    if static.get("defects"):
        lines.append(f"- {len(static['defects'])} luật có lỗi nội dung không phụ thuộc cảm biến (ví dụ dấu `\\` "
                     "kiểu Windows trong đường dẫn Linux) – luật chỉ kích hoạt với giá trị không thể có trên Linux.")
    return lines


def readme_table(ev: dict, wits: dict | None = None) -> list[str]:
    if not ev:
        return []
    s, lg = ev["variants"]["short"]["summary"], ev["variants"].get("long", {}).get("summary", {})
    out = ["| Thiết kế cảm biến | Luật kích hoạt (tiến trình ngắn) | Luật kích hoạt (tiến trình sống 1,5 s) "
           "| Kỹ thuật ATT&CK còn phủ | Nguyên nhân chính khi luật chết |", "|---|---|---|---|---|"]
    for d in _designs(ev):
        t = s[d]["techniques"]
        main = next(iter(s[d]["reasons"]), None)
        long_txt = f"{lg[d]['fired']}/{lg[d]['rules']}" if lg.get(d, {}).get("available") else "–"
        out.append(f"| {DESIGN_VI[d]} | {s[d]['fired']}/{s[d]['rules']} ({_pct(s[d]['coverage'])}) | {long_txt} | "
                   f"{t['effective']}/{t['claimed']} | {CAUSE_VI.get(main, '–') if main else '–'} |")
    out += ["", f"Kernel: {ev['campaign']['kernel']}. Mỗi luật được kiểm bằng đúng một thực thi nhân chứng; "
            "chi tiết trong [`docs/RESULTS.md`](docs/RESULTS.md)."]
    found = kernel_findings(ev, wits) if wits else []
    if found:
        out += ["", "**Hành vi kernel làm luật chết âm thầm, do phép đo phát hiện** (hợp đồng tĩnh không thấy):", "",
                *found]
    out += ["", '<p align="center"><img src="docs/figures/fig1_coverage.png" width="680" '
            'alt="Độ phủ thực theo thiết kế cảm biến"></p>']
    return out


def readme_en(ev: dict, static: dict) -> list[str]:
    if not ev:
        return []
    s = ev["variants"]["short"]["summary"]
    n = ev["campaign"]["witnesses"]
    parts = ", ".join(f"{d} {s[d]['fired']}/{n}" for d in _designs(ev))
    return [f"**Key results.** Every one of the {n} Linux process_creation rules of SigmaHQ got an inert witness, "
            f"executed on a real kernel ({ev['campaign']['kernel']}). Rules that actually fire, per sensor design "
            f"(short-lived processes): {parts}. The static field-contract linter agrees with the kernel measurement "
            f"for {_pct(min(s[d]['prediction']['agreement'] for d in _designs(ev)))}–"
            f"{_pct(max(s[d]['prediction']['agreement'] for d in _designs(ev)))} of the rules depending on the design."]


SYNC_TARGETS = {"README.md": ("RESULTS-TABLE", "RESULTS-EN"), "docs/de-cuong-nghien-cuu.md": ("RESULTS-SUMMARY",)}


def _replace_block(text: str, name: str, lines: list[str]) -> str:
    begin, end = f"<!-- {name}:BEGIN -->", f"<!-- {name}:END -->"
    if begin in text and end in text:
        pre, rest = text.split(begin, 1)
        return pre + "\n".join([begin, *lines, end]) + rest.split(end, 1)[1]
    return text


def _witness_index(results: Path) -> dict:
    w = _load(results, "witnesses.json") or {"witnesses": [], "rules": 0, "synthesised": 0}
    w["by_id"] = {x["rule_id"]: x for x in w["witnesses"]}
    return w


def sync_docs(results: Path, root: Path) -> list[Path]:
    ev, static = _load(results, "evaluation.json"), _load(results, "static.json")
    wits = _witness_index(results)
    if not ev or not static:
        return []
    blocks = {"RESULTS-TABLE": readme_table(ev, wits), "RESULTS-EN": readme_en(ev, static),
              "RESULTS-SUMMARY": summary_lines(ev, static, wits)}
    changed = []
    for rel, names in SYNC_TARGETS.items():
        p = root / rel
        if not p.exists():
            continue
        text = p.read_text(encoding="utf-8")
        new = text
        for name in names:
            new = _replace_block(new, name, blocks[name])
        if new != text:
            p.write_text(new, encoding="utf-8")
            changed.append(p)
    return changed


def write(results: Path, doc: Path, figures: Path) -> None:
    ev, static = _load(results, "evaluation.json"), _load(results, "static.json")
    rules = {r["rule_id"]: r for r in (_load(results, "rules.json") or [])}
    wits = _witness_index(results)
    rel = os.path.relpath(figures, doc.parent).replace(os.sep, "/")
    L = ["# Kết quả thực nghiệm", "",
         "> Tệp này được sinh tự động bằng `swit report` từ `results/*.json`; mọi con số đều tính từ dữ liệu. "
         "Chạy lại: `make reproduce` (phần đo trên kernel cần quyền root - xem README).", ""]
    if ev and static:
        L += ["## Tóm tắt", "", *summary_lines(ev, static, wits), ""]
    # ------------------------------------------------------------------ corpus
    src = Counter(r["source"] for r in rules.values())
    L += ["## 1. Tập luật và thực thi nhân chứng", "",
          f"SigmaHQ commit `{(wits.get('sigma_commit') or '')[:12]}`: {wits['rules']} luật Linux `process_creation` "
          f"({', '.join(f'{SOURCE_VI[k]}: {v}' for k, v in src.items())}). "
          f"Sinh được nhân chứng cho **{wits['synthesised']}/{wits['rules']}** luật; mỗi nhân chứng đã được kiểm "
          "bằng chính luật của nó trước khi chạy.", ""]
    if static:
        L += ["| Trường Sigma | Số luật dùng |", "|---|---|"]
        L += [f"| `{f}` | {n} |" for f, n in static["fields"].items() if n]
        L.append("")
        if static["defects"]:
            L += ["**Lỗi nội dung luật** (không phụ thuộc cảm biến):", ""]
            for rid, ds in static["defects"].items():
                L.append(f"- {rules.get(rid, {}).get('title', rid)}: `{'`, `'.join(ds)}`")
            L.append("")
    if not ev:
        L += ["_Chưa có kết quả chiến dịch trên kernel (`results/campaign`)._", ""]
        doc.write_text("\n".join(L) + "\n", encoding="utf-8")
        return
    # ------------------------------------------------------------------ campaign
    L += ["## 2. Chiến dịch trên kernel thật", "",
          f"Kernel: **{ev['campaign']['kernel']}**. Hai cảm biến thô chạy đồng thời (kernel audit qua netlink và "
          "cảm biến eBPF `execwit`); sáu thiết kế cảm biến được dựng từ hai luồng này (bảng ở mục 3). "
          "Mỗi luật được chạy hai lần: nhân chứng thoát ngay (như phần lớn lệnh thật) và nhân chứng sống 1,5 s. "
          "Nhân chứng thứ *i* được ghim vào CPU thứ *i* mod số CPU, để mọi CPU được dùng như nhau.", "",
          "| Biến thể | Cảm biến | Nhân chứng lỗi |", "|---|---|---|"]
    for v, m in ev["campaign"]["variants"].items():
        st = ", ".join(f"{k}: {s}" for k, s in m["sensors"].items())
        L.append(f"| {VARIANT_VI[v]} | {st} | {m['witness_failures']} |")
    L.append("")
    cost = {v: m["ebpf_stats"] for v, m in ev["campaign"]["variants"].items() if m.get("ebpf_stats")}
    if cost:
        L += ["Sức khoẻ và chi phí trong kernel của cảm biến eBPF (cả chiến dịch, đo bằng `BPF_ENABLE_STATS`):", "",
              "| Biến thể | Chương trình | Số lần chạy | Thời gian trung bình / lần | Bản ghi bị mất |",
              "|---|---|---|---|---|"]
        for v, st in cost.items():
            lost = sum(n for k, n in st["counters"].items() if k.endswith("_lost"))
            for prog, ps in st["programs"].items():
                avg = f"{ps['run_time_ns'] / ps['run_cnt']:.0f} ns" if ps["run_cnt"] and st.get("run_stats") else "–"
                L.append(f"| {VARIANT_VI[v]} | `{prog}` | {ps['run_cnt']} | {avg} | {lost} |")
        L.append("")
    # ------------------------------------------------------------------ coverage
    designs = _designs(ev)
    s = ev["variants"]["short"]["summary"]
    lg = ev["variants"].get("long", {}).get("summary", {})
    L += ["## 3. Độ phủ thực theo thiết kế cảm biến", "",
          f"![Độ phủ thực]({rel}/fig1_coverage.png)", "",
          "| Thiết kế | Hợp đồng trường (Image / CommandLine / ParentImage / CurrentDirectory / LogonId) "
          "| Kích hoạt – tiến trình ngắn | Kích hoạt – sống 1,5 s | Kỹ thuật ATT&CK còn phủ |",
          "|---|---|---|---|---|"]
    for d in designs:
        c = CONTRACTS[d]
        cells = [str(c[f]) if c[f] else "không có" for f in
                 ("Image", "CommandLine", "ParentImage", "CurrentDirectory", "LogonId")]
        ctr = f"mọi trường: {cells[0]}" if len(set(cells)) == 1 else " / ".join(cells)
        lt = f"{lg[d]['fired']}/{lg[d]['rules']} ({_pct(lg[d]['coverage'])})" if lg.get(d, {}).get("available") \
            else "–"
        t = s[d]["techniques"]
        L.append(f"| {DESIGN_VI[d]} | {ctr} | {s[d]['fired']}/{s[d]['rules']} ({_pct(s[d]['coverage'])}) | {lt} "
                 f"| {t['effective']}/{t['claimed']} |")
    L.append("")
    race = {v: ev["variants"][v].get("procfs_race") for v in ev["variants"] if ev["variants"][v].get("procfs_race")}
    if race:
        L += ["**Thiết kế eBPF + /proc là một cuộc đua.** User space chụp `/proc/<pid>` ngay khi nhận bản ghi exec; "
              "kết quả phụ thuộc việc tiến trình còn sống lúc đó hay không. Thời gian tính từ bản ghi exec (đồng hồ "
              "kernel) tới lúc đọc `/proc`:", "",
              "| Biến thể | Đọc kịp | Không kịp | Độ trễ khi đọc kịp (trung vị / p90 / max) | Độ trễ khi không kịp "
              "(trung vị) |", "|---|---|---|---|---|"]
        for v, r in race.items():
            q, m = r.get("latency_us_read"), r.get("latency_us_missed")
            qt = f"{q['p50']:.0f} / {q['p90']:.0f} / {q['max']:.0f} µs" if q else "–"
            mt = f"{m['p50']:.0f} µs" if m else "–"
            L.append(f"| {VARIANT_VI[v]} | {r['read']} | {r['missed']} | {qt} | {mt} |")
        L.append("")
        sh = race.get("short")
        if sh and sh["read"] + sh["missed"]:
            n_sh = sh["read"] + sh["missed"]
            verdict = ("thắng cuộc đua ở phần lớn" if sh["read"] * 2 >= n_sh else "chỉ thắng ở một phần nhỏ")
            L += [f"Hợp đồng tĩnh lấy trường hợp xấu nhất (tiến trình đã thoát) cho nhân chứng thoát ngay; trên máy "
                  f"chạy chiến dịch, bộ đọc của đề tài {verdict} số nhân chứng ({sh['read']}/{n_sh}). Kết quả này phụ "
                  "thuộc tải máy và độ trễ của agent (gom sự kiện theo lô, xử lý chậm): độ trễ càng lớn thì càng "
                  "nhiều tiến trình ngắn mất hết trường.", ""]
    # ------------------------------------------------------------------ causes
    L += ["## 4. Vì sao luật chết", "", f"![Nguyên nhân]({rel}/fig2_root_causes.png)", "",
          "Nguyên nhân được xác định bằng cách so từng trường mà luật dùng giữa sự kiện cảm biến tạo ra và sự kiện "
          "lý tưởng của nhân chứng (trường hỏng đầu tiên theo thứ tự Image, CommandLine, ParentImage, "
          "ParentCommandLine, CurrentDirectory, User, LogonId).", "",
          "| Thiết kế | Biến thể | Nguyên nhân (số luật) |", "|---|---|---|"]
    for v in ev["variants"]:
        vs = ev["variants"][v]["summary"]
        for d in designs:
            if vs[d]["reasons_detail"]:
                det = "; ".join(f"`{k}` {n}" for k, n in vs[d]["reasons_detail"].items())
                L.append(f"| {DESIGN_VI[d]} | {VARIANT_VI[v]} | {det} |")
    L.append("")
    # ------------------------------------------------------------------ predictions
    L += ["## 5. Dự đoán tĩnh (hợp đồng trường) so với đo trên kernel", "",
          "Dự đoán: áp hợp đồng của thiết kế lên sự kiện lý tưởng của nhân chứng rồi chạy luật – không cần kernel "
          "(với /proc, tiến trình ngắn lấy trường hợp xấu nhất: đã thoát). \"Chết tĩnh\": không nhân chứng nào "
          "của luật sống sót qua hợp đồng ngay cả trong trường hợp tốt nhất của thiết kế.", "",
          "| Thiết kế | Biến thể | Khớp | Đúng sống | Đúng chết | Dự đoán sống nhưng chết | Dự đoán chết nhưng sống "
          "| Luật chết tĩnh |", "|---|---|---|---|---|---|---|---|"]
    for v in ev["variants"]:
        vs = ev["variants"][v]["summary"]
        for d in designs:
            p = vs[d]["prediction"]
            dead = len(static["designs"][d]["statically_dead"])
            L.append(f"| {DESIGN_VI[d]} | {VARIANT_VI[v]} | {_pct(p['agreement'], 1)} | {p['tp']} | {p['tn']} | "
                     f"{p['fp']} | {p['fn']} | {dead} |")
    L.append("")
    disc = [r for v in ev["variants"] for r in ev["variants"][v]["rows"] if r["predicted"] != r["fired"]]
    if disc:
        notes = {STALE_PROCTITLE: "kernel ghi PROCTITLE đã lưu trong audit context trước execve, khi tiến trình "
                                  "đổi login uid (audit-kernel issue #170)",
                 TP_HOOK_SKIPPED: "chương trình BPF trên tracepoint syscall không chạy trên CPU của nhân chứng, "
                                  "nên không có bản ghi argv (mục 6)",
                 PROCFS_IN_TIME: "hợp đồng giả định tiến trình đã thoát trước khi /proc được đọc; thực tế user "
                                 "space đọc kịp (xem bảng thời gian đọc /proc ở mục 3)"}
        groups: dict = {}
        for r in disc:
            key = (r["design"], explain(r, wits["by_id"]), r["fired"])
            groups.setdefault(key, {})[r["rule_id"]] = True
        L += ["**Các trường hợp đo khác dự đoán** (giá trị của phép đo động):", "",
              "| Thiết kế | Đo được | Giải thích | Số luật | Ví dụ |", "|---|---|---|---|---|"]
        for (d, why, fired), ids in sorted(groups.items(), key=lambda kv: -len(kv[1])):
            ex = "; ".join(rules.get(i, {}).get("title", i) for i in list(ids)[:3])
            L.append(f"| {DESIGN_VI[d]} | {'kích hoạt' if fired else 'không kích hoạt'} | "
                     f"{notes.get(why, f'`{why}`')} | {len(ids)} | {ex} |")
        L.append("")
    # ------------------------------------------------------------------ hooks by CPU
    if any(ev["variants"][v].get("hooks_by_cpu") for v in ev["variants"]):
        L += ["## 6. Hai hook eBPF lấy argv, theo CPU", "",
              f"Cảm biến `execwit` chép argv ở cả hai hook trong cùng một lần chạy: {HOOK_VI['tp']} (cách của "
              "`execsnoop` trong libbpf-tools và các script bpftrace) và "
              f"{HOOK_VI['raw']} lọc theo số hiệu syscall (cách của Falco, Tracee). Hợp đồng trường của hai thiết kế "
              "giống hệt nhau; khác biệt dưới đây chỉ do kernel.", ""]
        if (fig4 := figures / "fig4_hooks_by_cpu.png").exists():
            L += [f"![Hook theo CPU]({rel}/{fig4.name})", ""]
        L += ["| Biến thể | CPU | Nhân chứng | Có argv từ tracepoint syscall | Có argv từ raw sys_enter |",
              "|---|---|---|---|---|"]
        for v in ev["variants"]:
            for cpu, r in (ev["variants"][v].get("hooks_by_cpu") or {}).items():
                L.append(f"| {VARIANT_VI[v]} | {cpu} | {r['witnesses']} | {r['tp']} | {r['raw']} |")
        L.append("")
        ht = hook_totals(ev)
        if ht and ht["tp"] < ht["raw"]:
            L += [f"Trên kernel này, chương trình gắn vào tracepoint syscall chỉ chạy trên CPU "
                  f"{', '.join(ht['tp_cpus'])} – CPU mà perf event của nó được mở (`perf_event_open(..., cpu=0)`, "
                  "như libbpf làm) – còn hook raw nhận đủ. Đây là một lỗi kernel đã được báo cáo: bản backport "
                  "`be94a3a77e7e` (\"tracing: perf: Fix stale head for perf syscall tracing\") thêm một lệnh "
                  "`return` sớm trong `perf_syscall_enter()` khi danh sách perf event của CPU hiện tại rỗng, trước "
                  "khi kiểm tra chương trình BPF; nó ảnh hưởng các tracepoint syscall có đọc bộ nhớ người dùng như "
                  f"`sys_enter_execve`, `sys_enter_openat` (bản vá revert cho 7.1.y và thảo luận: {REGRESSION_URL}). "
                  "Cảm biến không báo lỗi gì: chương trình nạp và gắn thành công, chỉ đơn giản là không chạy.", ""]

    # ------------------------------------------------------------------ cap sweep
    if ev.get("cap_sweep"):
        L += ["## 7. Giới hạn chép argv của cảm biến eBPF", "", f"![Giới hạn chép]({rel}/fig3_cap_sweep.png)", "",
              "Cùng các bản ghi argv (hook raw, biến thể tiến trình ngắn), chuẩn hoá lại với giới hạn khác nhau; "
              "ô viền cam là mặc định của bcc `execsnoop` (20 tham số × 127 ký tự).", ""]
        args = sorted({g["max_args"] for g in ev["cap_sweep"]})
        lens = sorted({g["arg_len"] for g in ev["cap_sweep"]})
        val = {(g["max_args"], g["arg_len"]): g for g in ev["cap_sweep"]}
        L += ["| Số tham số \\ ký tự | " + " | ".join(str(x - 1) for x in lens) + " |",
              "|---|" + "---|" * len(lens)]
        for a in args:
            L.append(f"| {a} | " + " | ".join(f"{val[(a, x)]['fired']}" for x in lens) + " |")
        L.append("")
    # ------------------------------------------------------------------ by level / source
    lv = [k for k in LEVEL_VI if any(k in s[d]["by_level"] for d in designs)]
    L += ["## 8. Theo mức độ của luật (tiến trình ngắn)", "",
          "| Thiết kế | " + " | ".join(LEVEL_VI[k] for k in lv) + " |", "|---|" + "---|" * len(lv)]
    for d in designs:
        cells = [f"{s[d]['by_level'][k]['fired']}/{s[d]['by_level'][k]['rules']}" if k in s[d]["by_level"] else "–"
                 for k in lv]
        L.append(f"| {DESIGN_VI[d]} | " + " | ".join(cells) + " |")
    L.append("")
    # ------------------------------------------------------------------ dead rules
    rows = ev["variants"]["short"]["rows"]
    live_somewhere = {r["rule_id"] for r in rows if r["fired"]}
    never = sorted({r["rule_id"] for r in rows} - live_somewhere)
    L += ["## 9. Luật chết theo thiết kế (tiến trình ngắn)", ""]
    for d in designs:
        dead = [r for r in rows if r["design"] == d and not r["fired"]]
        if dead and len(dead) > 30:
            det = "; ".join(f"`{k}` {n}" for k, n in s[d]["reasons_detail"].items())
            L += [f"**{DESIGN_VI[d]}** – {len(dead)} luật ({det}).", ""]
        elif dead:
            L.append(f"**{DESIGN_VI[d]}** – {len(dead)} luật:")
            L.append("")
            for r in dead:
                L.append(f"- {rules.get(r['rule_id'], {}).get('title', r['rule_id'])} (`{r['reason']}`)")
            L.append("")
    if never:
        L += [f"Luật không kích hoạt ở *bất kỳ* thiết kế nào: {len(never)}.", ""]
    doc.write_text("\n".join(L) + "\n", encoding="utf-8")
