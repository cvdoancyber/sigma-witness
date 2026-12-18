# sigma-witness

**Kiểm chứng end-to-end luật phát hiện Sigma trên Linux bằng thực thi "nhân chứng" vô hại – đo độ phủ thực qua các thiết kế cảm biến eBPF và audit**
*End-to-end validation of Linux Sigma detections with inert witness executions – measuring real coverage across eBPF and audit sensor designs*

[![ci](https://github.com/cvdoancyber/sigma-witness/actions/workflows/ci.yml/badge.svg)](.github/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.11%2B-blue) ![license](https://img.shields.io/badge/license-MIT-green)

> Đề tài nghiên cứu khoa học: *"Luật chết trong phát hiện xâm nhập Linux: sinh thực thi nhân chứng vô hại từ luật
> Sigma để đo độ phủ thực của SIEM qua các thiết kế cảm biến eBPF/audit"* – thuyết minh đầy đủ:
> [docs/de-cuong-nghien-cuu.md](docs/de-cuong-nghien-cuu.md) · phương pháp: [docs/METHOD.md](docs/METHOD.md)

## Vấn đề

SOC thường tính độ phủ MITRE ATT&CK bằng cách đếm luật đã triển khai. Nhưng một luật chỉ kích hoạt khi cảm biến
thật sự cung cấp đúng trường dữ liệu mà luật cần – đường dẫn tiến trình, dòng lệnh đầy đủ, tiến trình cha, thư mục
làm việc, login uid. Trên Linux, các thiết kế cảm biến rất khác nhau (auditd, eBPF chép tham số trong kernel, eBPF rồi
đọc thêm từ `/proc`, cảm biến tối giản chỉ có tên tác vụ…), và mỗi thiết kế lặng lẽ làm hỏng một nhóm luật khác nhau.

Các cách kiểm chứng hiện có đều hụt một khâu: chèn sự kiện giả vào SIEM thì **bỏ qua cảm biến**; chạy mô phỏng tấn
công thật thì **rủi ro và không phủ từng luật**; kiểm tra cú pháp thì **không nói gì về khả năng kích hoạt**. Nghiên
cứu năm 2026 về các lựa chọn telemetry của kernel đo overhead, mất log và TOCTOU nhưng **không đo luật phát hiện nào
thực sự chạy được** trên từng thiết kế.

## Cách tiếp cận

```
 luật Sigma ──► tổng hợp nhân chứng ──► thực thi vô hại ──► kernel ──► cảm biến ──► chuẩn hoá ──► luật có kích hoạt?
   (SigmaHQ)    (DNF + giải ràng buộc    (stub rỗng, mount              audit        6 thiết kế     độ phủ thực,
                 chuỗi, kiểm bằng luật)   namespace riêng)              eBPF          cảm biến       nguyên nhân
                         │
                         └──► linter tĩnh "hợp đồng trường" ──► dự đoán luật chết trước khi triển khai
```

1. **Nhân chứng**: với mỗi luật Linux `process_creation`, đưa điều kiện về dạng tuyển chuẩn (DNF), dựng giá trị cho
   từng trường (`contains`/`startswith`/`endswith`/`re`/`all`, có tránh bộ lọc `not`), rồi chỉ chấp nhận khi chính
   luật đó khớp với sự kiện lý tưởng.
2. **Thực thi vô hại**: một tiến trình con vào mount namespace riêng, dùng overlay để binary `wexec` xuất hiện đúng
   đường dẫn ảnh và đường dẫn tiến trình cha *chỉ trong namespace đó*, chạy với đúng argv, thư mục làm việc,
   login uid. `wexec` không làm gì cả: lệnh `nc -c sh` của nhân chứng không mở kết nối nào.
3. **Hai cảm biến thô, sáu thiết kế**: kernel audit qua netlink và cảm biến eBPF của đề tài (`execwit`, nạp bằng loader
   không cần libbpf) ghi đồng thời; từ đó dựng `audit·EXECVE`, `audit·PROCTITLE`, `eBPF·argv` lấy từ tracepoint
   `syscalls:sys_enter_execve` (kiểu libbpf-tools/bpftrace), `eBPF·argv` lấy từ raw tracepoint `sys_enter` (kiểu
   Falco/Tracee), `eBPF + /proc`, `eBPF·chỉ comm`. Nhân chứng được ghim lần lượt vào từng CPU.
4. **Đo và giải thích**: luật có kích hoạt trên sự kiện thật của nhân chứng không, nếu không thì trường nào hỏng và vì
   sao (không có trường, bản ghi bị mất, bị cắt, đường dẫn bị chuẩn hoá, sự kiện mất…).
5. **Linter tĩnh**: áp "hợp đồng trường" của từng thiết kế lên sự kiện lý tưởng để dự đoán luật chết mà không cần
   kernel; đối chiếu với phép đo để biết linter tin được tới đâu.

## Kết quả chính

<!-- RESULTS-TABLE:BEGIN -->
_Số liệu chiến dịch trên kernel (chạy trong GitHub Actions) sẽ được đưa vào đây; kết quả tĩnh đã có trong
[`docs/RESULTS.md`](docs/RESULTS.md)._
<!-- RESULTS-TABLE:END -->

### Hai hành vi kernel làm luật chết âm thầm

1. **PROCTITLE cũ sau khi đổi login uid.** Tiến trình ghi `/proc/self/loginuid` (như `pam_loginuid` khi đăng nhập SSH)
   rồi `execve`: bản ghi PROCTITLE vẫn chứa dòng lệnh của tiến trình *cũ*, nên luật dựa trên PROCTITLE không kích hoạt
   dù EXECVE đúng (linux-audit/audit-kernel issue #170).
2. **Chương trình BPF trên tracepoint `syscalls:sys_enter_execve` không chạy.** Trên runner dùng kernel
   7.0.0-1020-azure (Ubuntu 26.04, CI ngày 18/12/2026), chương trình này chạy 0 lần trong khi `sched_process_exec` ghi
   nhận lệnh `exec` của phép thử – phù hợp với lỗi backport `be94a3a77e7e` trong `perf_syscall_enter()` đã được báo cáo
   cho kernel 7.0/7.1: chương trình chỉ chạy trên CPU có perf event (CPU 0). Trên 7.0.0-1024-azure hiện tượng không
   còn. Vì vậy `execwit` ghi argv ở cả hai hook và ghim nhân chứng lần lượt vào từng CPU: nếu lỗi tái xuất hiện, chiến
   dịch đo được ngay những luật bị mất (`docs/RESULTS.md`, mục 6).

## An toàn

Nhân chứng **không thực hiện hành vi** mà dòng lệnh mô tả: ảnh tiến trình là một chương trình C rỗng
([`stubs/wexec.c`](stubs/wexec.c)) thoát ngay. File chỉ được đặt trong mount namespace riêng của từng nhân chứng
(overlay trên tmpfs), nên hệ thống tệp của máy không bị tạo, sửa hay che khuất. Chiến dịch đo vẫn cần quyền root vì
phải nạp cảm biến eBPF/audit – nên chạy trên VM thử nghiệm hoặc CI.

## Chạy

```bash
pip install -e ".[dev]"
make fetch-sigma                    # SigmaHQ tại commit đã ghim trong data/sigma.lock
swit synth                          # một nhân chứng cho mỗi luật  -> results/witnesses.json
swit lint --design ebpf-kernel      # luật nào thiết kế này không bao giờ kích hoạt được (tĩnh)
swit show --rule "Netcat Reverse"   # xem nhân chứng của một luật

# đo trên kernel (root; cần clang + libbpf-dev để build cảm biến)
make build
sudo "$(command -v python3)" -m sigmawitness campaign --out results/campaign --require-sensors

make reproduce                      # tính lại mọi con số, hình và docs/RESULTS.md từ dữ liệu đã commit
```

CI chạy lại toàn bộ chiến dịch trên kernel của GitHub runner ở mỗi lần push (job `campaign`); tải artifact
`campaign` của một lần chạy rồi `make import-campaign ZIP=campaign.zip` để dùng số liệu đó.

## Cấu trúc

| Thành phần | Vai trò |
|---|---|
| `src/sigmawitness/rules.py`, `matcher.py` | Nạp corpus Sigma (pySigma) và đánh giá luật theo ngữ nghĩa Sigma |
| `src/sigmawitness/witness.py`, `regexgen.py` | Tổng hợp nhân chứng (DNF, ràng buộc chuỗi, sinh chuỗi khớp regex) |
| `src/sigmawitness/runner.py`, `stubs/wexec.c` | Thực thi vô hại trong mount namespace riêng |
| `sensors/linux-ebpf/execwit.bpf.c`, `src/sigmawitness/sensors/` | Cảm biến eBPF, loader không cần libbpf, collector audit, 5 bộ chuẩn hoá |
| `src/sigmawitness/contract.py` | Hợp đồng trường, dự đoán tĩnh, phát hiện lỗi nội dung luật |
| `src/sigmawitness/campaign.py`, `evaluate.py` | Chiến dịch đo, chấm điểm, nguyên nhân, quét giới hạn argv |
| `results/` | Nhân chứng, siêu dữ liệu luật, bản ghi chiến dịch (chỉ tiến trình nhân chứng), kết quả |

## Giới hạn

* Mỗi luật được kiểm bằng **một** nhân chứng (một nhánh DNF): kết quả cho biết luật *có thể* kích hoạt qua cảm biến,
  không phải mọi biến thể tấn công đều bị bắt; khả năng gây báo động giả không nằm trong phạm vi.
* Phạm vi hiện tại là `process_creation` (phần lớn luật Linux của SigmaHQ); `file_event`, `network_connection` và luật
  `auditd` thô là hướng mở rộng.
* Kết quả phụ thuộc kernel và cấu hình (ví dụ merged-`/usr`); chiến dịch ghi lại kernel đã dùng và có thể chạy lại.

## English summary

Detection coverage is usually counted in deployed rules, but a rule only fires if the sensor actually delivers the
fields it needs. **sigma-witness** synthesises, for every Linux `process_creation` rule of SigmaHQ, an *inert witness
execution* – right executable path, argv, parent, working directory and login uid, but a binary that does nothing –
runs it on a real kernel inside a private mount namespace, records it with kernel audit and an eBPF sensor, rebuilds
six common sensor designs from those streams (including argv capture from the per-syscall tracepoint and from the raw
`sys_enter` tracepoint), and reports which rules really fire, why the others die, and how well a static field-contract
linter predicts it.

<!-- RESULTS-EN:BEGIN -->
<!-- RESULTS-EN:END -->

## Trích dẫn · Giấy phép

Xem [`CITATION.cff`](CITATION.cff). Mã nguồn: MIT; chương trình BPF: GPL-2.0; luật Sigma: DRL 1.1, không phân phối
lại trong repo (xem [`NOTICE`](NOTICE)).
