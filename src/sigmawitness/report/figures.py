"""Figures for docs/RESULTS.md (matplotlib, PNG, Vietnamese labels).

Palette: the validated categorical order (blue, orange, aqua, yellow) plus a
neutral grey; sequential data (the cap sweep) uses one blue ramp. Text stays in
neutral inks; every figure has a table twin in RESULTS.md.
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

BLUE, ORANGE, AQUA, YELLOW, GREY = "#257de0", "#f47230", "#00b894", "#f2a600", "#9a9a9a"
INK, INK2, GRID = "#191919", "#666666", "#e6e6e6"
DESIGN_VI = {"audit-execve": "audit · EXECVE", "audit-proctitle": "audit · PROCTITLE",
             "ebpf-kernel": "eBPF · argv (tracepoint sys_enter_execve)",
             "ebpf-raw": "eBPF · argv (raw tracepoint sys_enter)", "ebpf-procfs": "eBPF + đọc /proc",
             "ebpf-comm": "eBPF · chỉ tên tác vụ (comm)"}
VARIANT_VI = {"short": "tiến trình ngắn (thoát ngay)", "long": "tiến trình sống 1,5 s"}
CAUSE_VI = {"unavailable": "cảm biến không có trường", "record_lost": "bản ghi bị mất",
            "truncated": "giá trị bị cắt ngắn", "value_differs": "giá trị khác",
            "path_canonicalised": "đường dẫn bị chuẩn hoá", "task_name_only": "chỉ có tên tác vụ",
            "event_missing": "không thấy sự kiện", "other": "khác"}
# one fixed colour per cause (categorical slots in their validated order; "other" stays neutral)
CAUSE_COLOR = {"unavailable": "#257de0", "record_lost": "#f47230", "truncated": "#00b894",
               "value_differs": "#f2a600", "path_canonicalised": "#ee7fac", "task_name_only": "#008a17",
               "event_missing": "#6a4ce2", "other": "#c9c9c9"}

plt.rcParams.update({"font.family": ["Inter", "DejaVu Sans"], "axes.titleweight": "regular"})


def _style(ax, grid_axis="x"):
    ax.spines[["top", "right"]].set_visible(False)
    ax.spines[["left", "bottom"]].set_color(INK2)
    ax.tick_params(colors=INK2, labelsize=8)
    ax.grid(axis=grid_axis, color=GRID, linewidth=0.6)
    ax.set_axisbelow(True)


def _legend_above(ax, ncol: int) -> int:
    """Legend between the title and the plot, so it never covers a bar; returns the rows it takes."""
    n = len(ax.get_legend_handles_labels()[0])
    ax.legend(fontsize=7, frameon=False, loc="lower left", bbox_to_anchor=(0, 1.0), ncol=ncol,
              handlelength=1.2, columnspacing=1.4, borderaxespad=0.2)
    return -(-n // ncol)


def _title(ax, text: str, legend_rows: int) -> None:
    ax.set_title(text, color=INK, fontsize=10, loc="left", pad=8 + 13 * legend_rows)


def _designs(ev: dict) -> list[str]:
    s = ev["variants"].get("short", next(iter(ev["variants"].values())))["summary"]
    return [d for d in DESIGN_VI if s.get(d, {}).get("available")]


def fig_coverage(ev: dict, out: Path) -> None:
    designs = _designs(ev)
    variants = [v for v in ("short", "long") if v in ev["variants"]]
    fig, ax = plt.subplots(figsize=(7.0, 0.62 * len(designs) + 1.5), dpi=160)
    _style(ax)
    h = 0.8 / len(variants)
    for j, v in enumerate(variants):
        summ = ev["variants"][v]["summary"]
        ys = [i - 0.4 + h / 2 + j * h for i in range(len(designs))]
        vals = [100 * summ[d]["coverage"] for d in designs]
        ax.barh(ys, vals, height=h * 0.86, color=(BLUE, ORANGE)[j], label=VARIANT_VI[v])
        for y, d, val in zip(ys, designs, vals, strict=True):
            ax.text((val if val < 90 else 100) + 1.2, y, f"{summ[d]['fired']}/{summ[d]['rules']}", va="center",
                    fontsize=7, color=INK2)
    ax.axvline(100, color=INK2, lw=0.8, ls=(0, (3, 3)))
    ax.text(100, len(designs) - 0.45, "độ phủ khai báo", fontsize=7, color=INK2, ha="right", va="bottom")
    ax.set_yticks(range(len(designs)))
    ax.set_yticklabels([DESIGN_VI[d] for d in designs], fontsize=8, color=INK)
    ax.invert_yaxis()
    ax.set_xlim(0, 112)
    ax.set_xlabel("% luật Sigma kích hoạt trên thực thi nhân chứng của chính nó", fontsize=8, color=INK)
    n = ev["campaign"]["witnesses"]
    _title(ax, f"Độ phủ thực theo thiết kế cảm biến – {n} luật Linux process_creation", _legend_above(ax, 2))
    fig.tight_layout()
    fig.savefig(out, bbox_inches="tight", pad_inches=0.12)
    plt.close(fig)


def fig_causes(ev: dict, out: Path, variant: str = "short") -> None:
    summ = ev["variants"][variant]["summary"]
    designs = [d for d in _designs(ev) if summ[d]["rules"] - summ[d]["fired"] > 0]
    if not designs:
        return
    causes = [c for c in CAUSE_VI if any(summ[d]["reasons"].get(c) for d in designs)]
    fig, ax = plt.subplots(figsize=(7.0, 0.55 * len(designs) + 1.6), dpi=160)
    _style(ax)
    left = [0.0] * len(designs)
    for c in causes:
        vals = [summ[d]["reasons"].get(c, 0) for d in designs]
        ax.barh(range(len(designs)), vals, left=left, height=0.62, color=CAUSE_COLOR[c], label=CAUSE_VI[c],
                edgecolor="white", linewidth=1.2)
        left = [a + b for a, b in zip(left, vals, strict=True)]
    for i, tot in enumerate(left):
        ax.text(tot + 1, i, f"{int(tot)}", va="center", fontsize=7, color=INK2)
    ax.set_yticks(range(len(designs)))
    ax.set_yticklabels([DESIGN_VI[d] for d in designs], fontsize=8, color=INK)
    ax.invert_yaxis()
    ax.set_xlabel("số luật không kích hoạt", fontsize=8, color=INK)
    _title(ax, f"Vì sao luật chết – {VARIANT_VI[variant]}", _legend_above(ax, 3))
    fig.tight_layout()
    fig.savefig(out, bbox_inches="tight", pad_inches=0.12)
    plt.close(fig)


def fig_cap_sweep(ev: dict, out: Path) -> None:
    grid = ev.get("cap_sweep")
    if not grid:
        return
    args = sorted({g["max_args"] for g in grid})
    lens = sorted({g["arg_len"] for g in grid})
    val = {(g["max_args"], g["arg_len"]): 100 * g["fired"] / g["rules"] for g in grid}
    data = [[val[(a, ln)] for ln in lens] for a in args]
    fig, ax = plt.subplots(figsize=(5.6, 3.9), dpi=160)
    lo = min(min(r) for r in data)
    im = ax.imshow(data, cmap="Blues", vmin=max(0, lo - 10), vmax=100, aspect="auto")
    for i, a in enumerate(args):
        for j, ln in enumerate(lens):
            v = data[i][j]
            ax.text(j, i, f"{v:.0f}", ha="center", va="center", fontsize=7,
                    color="white" if v > (lo + 100) / 2 + 5 else INK)
            if (a, ln) == (20, 128):
                ax.add_patch(plt.Rectangle((j - 0.5, i - 0.5), 1, 1, fill=False, ec=ORANGE, lw=2))
    ax.set_xticks(range(len(lens)))
    ax.set_xticklabels([f"{ln - 1}" for ln in lens], fontsize=8, color=INK2)
    ax.set_yticks(range(len(args)))
    ax.set_yticklabels([str(a) for a in args], fontsize=8, color=INK2)
    ax.set_xlabel("số ký tự tối đa mỗi tham số", fontsize=8, color=INK)
    ax.set_ylabel("số tham số tối đa", fontsize=8, color=INK)
    ax.set_title("eBPF argv: % luật còn kích hoạt theo giới hạn chép", color=INK, fontsize=10, loc="left")
    cb = fig.colorbar(im, ax=ax, fraction=0.04, pad=0.02)
    cb.ax.tick_params(labelsize=7, colors=INK2)
    fig.text(0.01, 0.01, "Ô viền cam: mặc định của bcc execsnoop (20 tham số × 127 ký tự).", fontsize=7, color=INK2)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(out, bbox_inches="tight", pad_inches=0.12)
    plt.close(fig)


def fig_hooks(ev: dict, out: Path, variant: str = "short") -> None:
    by_cpu = ev["variants"].get(variant, {}).get("hooks_by_cpu") or {}
    if not by_cpu or "None" in by_cpu:
        return
    cpus = list(by_cpu)
    series = (("tp", "tracepoint syscalls:sys_enter_execve", BLUE), ("raw", "raw tracepoint sys_enter", ORANGE))
    fig, ax = plt.subplots(figsize=(7.0, 0.55 * len(cpus) + 1.6), dpi=160)
    _style(ax)
    h = 0.8 / len(series)
    for j, (key, label, color) in enumerate(series):
        ys = [i - 0.4 + h / 2 + j * h for i in range(len(cpus))]
        vals = [100 * by_cpu[c][key] / by_cpu[c]["witnesses"] for c in cpus]
        ax.barh(ys, vals, height=h * 0.86, color=color, label=label)
        for y, c, v in zip(ys, cpus, vals, strict=True):
            ax.text(v + 1, y, f"{by_cpu[c][key]}/{by_cpu[c]['witnesses']}", va="center", fontsize=7, color=INK2)
    ax.set_yticks(range(len(cpus)))
    ax.set_yticklabels([f"CPU {c}" for c in cpus], fontsize=8, color=INK)
    ax.invert_yaxis()
    ax.set_xlim(0, 112)
    ax.set_xlabel("% nhân chứng có bản ghi argv từ hook", fontsize=8, color=INK)
    _title(ax, f"Bản ghi argv theo CPU và hook eBPF – {VARIANT_VI[variant]}", _legend_above(ax, 2))
    fig.text(0.01, 0.01, f"Kernel {ev['campaign']['kernel']}; nhân chứng được ghim lần lượt vào từng CPU.",
             fontsize=7, color=INK2)
    fig.tight_layout(rect=(0, 0.04, 1, 1))
    fig.savefig(out, bbox_inches="tight", pad_inches=0.12)
    plt.close(fig)


def make_all(results: Path, figdir: Path) -> list[Path]:
    figdir.mkdir(parents=True, exist_ok=True)
    p = results / "evaluation.json"
    if not p.exists():
        return []
    ev = json.loads(p.read_text())
    out = []
    for name, fn in (("fig1_coverage.png", fig_coverage), ("fig2_root_causes.png", fig_causes),
                     ("fig3_cap_sweep.png", fig_cap_sweep), ("fig4_hooks_by_cpu.png", fig_hooks)):
        fn(ev, figdir / name)
        if (figdir / name).exists():
            out.append(figdir / name)
    return out
