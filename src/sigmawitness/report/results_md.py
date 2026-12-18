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
    return row["reason"] or "fired"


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
    agree = [s[d]["prediction"]["agreement"] for d in _designs(ev)]
    lines.append(f"- **Linter tĩnh \"hợp đồng trường\"** dự đoán đúng kết quả đo trên kernel ở "
                 f"{_pct(min(agree))}–{_pct(max(agree))} số luật tuỳ thiết kế; số luật *không bao giờ* kích hoạt "
                 "được theo hợp đồng: " + ", ".join(f"{DESIGN_VI[d]} {k}" for d, k in dead_static.items()) + ".")
    disc = [r for r in ev["variants"]["short"]["rows"] if r["predicted"] and not r["fired"]]
    stale = [r for r in disc if explain(r, wits["by_id"]) == STALE_PROCTITLE]
    if stale:
        lines.append(f"- Phép đo động phát hiện hành vi mà hợp đồng không mô tả: **PROCTITLE bị cũ** ở {len(stale)} "
                     "nhân chứng có đặt login uid (như pam_loginuid khi đăng nhập SSH) – kernel ghi dòng lệnh "
                     "của tiến trình *trước* execve, nên luật dựa trên PROCTITLE không kích hoạt.")
    if static.get("defects"):
        lines.append(f"- {len(static['defects'])} luật có lỗi nội dung không phụ thuộc cảm biến (ví dụ dấu `\\` "
                     "kiểu Windows trong đường dẫn Linux) – luật chỉ kích hoạt với giá trị không thể có trên Linux.")
    return lines


def readme_table(ev: dict) -> list[str]:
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
    blocks = {"RESULTS-TABLE": readme_table(ev), "RESULTS-EN": readme_en(ev, static),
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
          "cảm biến eBPF `execwit`); năm thiết kế cảm biến được dựng từ hai luồng này (bảng ở mục 3). "
          "Mỗi luật được chạy hai lần: nhân chứng thoát ngay (như phần lớn lệnh thật) và nhân chứng sống 1,5 s.", "",
          "| Biến thể | Cảm biến | Nhân chứng lỗi |", "|---|---|---|"]
    for v, m in ev["campaign"]["variants"].items():
        st = ", ".join(f"{k}: {s}" for k, s in m["sensors"].items())
        L.append(f"| {VARIANT_VI[v]} | {st} | {m['witness_failures']} |")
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
        ctr = " / ".join(str(c[f]) if c[f] else "không có" for f in
                         ("Image", "CommandLine", "ParentImage", "CurrentDirectory", "LogonId"))
        lt = f"{lg[d]['fired']}/{lg[d]['rules']} ({_pct(lg[d]['coverage'])})" if lg.get(d, {}).get("available") \
            else "–"
        t = s[d]["techniques"]
        L.append(f"| {DESIGN_VI[d]} | {ctr} | {s[d]['fired']}/{s[d]['rules']} ({_pct(s[d]['coverage'])}) | {lt} "
                 f"| {t['effective']}/{t['claimed']} |")
    L.append("")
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
          "Dự đoán: áp hợp đồng của thiết kế lên sự kiện lý tưởng của nhân chứng rồi chạy luật – không cần kernel. "
          "\"Chết tĩnh\": không nhân chứng nào của luật sống sót qua hợp đồng (tổng hợp nhân chứng có ràng buộc "
          "hợp đồng).", "",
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
        L += ["**Các trường hợp đo khác dự đoán** (giá trị của phép đo động):", "",
              "| Luật | Thiết kế | Đo được | Giải thích |", "|---|---|---|---|"]
        seen = set()
        for r in disc:
            key = (r["rule_id"], r["design"])
            if key in seen:
                continue
            seen.add(key)
            why = explain(r, wits["by_id"])
            note = ("kernel dùng PROCTITLE đã lưu trong audit context trước execve (audit-kernel issue #170)"
                    if why == STALE_PROCTITLE else f"`{why}`")
            L.append(f"| {rules.get(r['rule_id'], {}).get('title', r['rule_id'])} | {DESIGN_VI[r['design']]} | "
                     f"{'kích hoạt' if r['fired'] else 'không kích hoạt'} | {note} |")
        L.append("")
    # ------------------------------------------------------------------ cap sweep
    if ev.get("cap_sweep"):
        L += ["## 6. Giới hạn chép argv của cảm biến eBPF", "", f"![Giới hạn chép]({rel}/fig3_cap_sweep.png)", "",
              "Cùng luồng eBPF của biến thể tiến trình ngắn, chuẩn hoá lại với giới hạn khác nhau.", ""]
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
    L += ["## 7. Theo mức độ của luật (tiến trình ngắn)", "",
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
    L += ["## 8. Luật chết theo thiết kế (tiến trình ngắn)", ""]
    for d in designs:
        dead = [r for r in rows if r["design"] == d and not r["fired"]]
        if dead and len(dead) < len(rules):
            L.append(f"**{DESIGN_VI[d]}** – {len(dead)} luật:")
            L.append("")
            for r in dead:
                L.append(f"- {rules.get(r['rule_id'], {}).get('title', r['rule_id'])} (`{r['reason']}`)")
            L.append("")
        elif dead:
            L += [f"**{DESIGN_VI[d]}** – toàn bộ {len(dead)} luật (nguyên nhân chính: "
                  f"`{next(iter(s[d]['reasons_detail']))}`).", ""]
    if never:
        L += [f"Luật không kích hoạt ở *bất kỳ* thiết kế nào: {len(never)}.", ""]
    doc.write_text("\n".join(L) + "\n", encoding="utf-8")
