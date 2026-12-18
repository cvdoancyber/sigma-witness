# Thuyết minh đề tài nghiên cứu khoa học

## 1. Tên đề tài

**Tiếng Việt:** Luật chết trong phát hiện xâm nhập Linux: sinh thực thi nhân chứng vô hại từ luật Sigma để đo độ phủ
thực của SIEM qua các thiết kế cảm biến eBPF/audit.

**Tiếng Anh:** Dead rules on Linux: witness-driven, end-to-end validation of Sigma detections across eBPF and audit
telemetry.

**Lĩnh vực:** An toàn thông tin – vận hành SOC/SIEM, kỹ thuật phát hiện (detection engineering), telemetry nhân Linux
(eBPF, Linux audit).

## 2. Tính cấp thiết

Trung tâm điều hành an ninh (SOC) báo cáo độ phủ MITRE ATT&CK bằng cách đếm luật phát hiện đang chạy. Con số này
ngầm giả định rằng mọi luật đã triển khai đều *có thể* kích hoạt. Khảo sát doanh nghiệp năm 2025 cho thấy trung bình
13% luật trong SIEM không bao giờ kích hoạt vì nguồn log cấu hình sai hoặc thiếu trường [2]. Trên Linux, vấn đề còn
nặng hơn vì không có một nguồn telemetry chuẩn như Sysmon trên Windows: mỗi tổ chức dùng một thiết kế cảm biến khác
nhau – auditd, công cụ eBPF chép tham số trong kernel, agent đọc thêm `/proc`, cảm biến tối giản – và mỗi thiết kế
cung cấp các trường với ngữ nghĩa khác nhau. Các lỗi đã biết gồm: tiến trình sống quá ngắn khiến agent không kịp đọc
`/proc` [3], đọc tham số system call sớm có thể ghi sai giá trị (TOCTOU) [1][5], theo dõi fork/exec dễ sai thứ tự
[6], và ngay cả bộ luật cộng đồng cũng cần ánh xạ trường riêng cho từng nguồn [11].

Hệ quả: một luật Sigma có thể hợp lệ về cú pháp, đúng về logic, nhưng *chết* trên cảm biến cụ thể mà SOC đang dùng –
và không ai biết cho tới khi một sự cố bị bỏ sót.

## 3. Tổng quan và khoảng trống nghiên cứu

| Hướng hiện có | Làm được | Còn thiếu |
|---|---|---|
| Mô phỏng sự kiện ở tầng SIEM (ví dụ event simulation của Google SecOps [7]), CI cho luật Sigma với fixture tổng hợp | Kiểm logic luật, chạy nhanh, lặp lại được | Sự kiện được bơm thẳng vào SIEM nên **bỏ qua cảm biến**: không phát hiện được trường thiếu hay sai do cảm biến |
| Kiểm chứng bằng mô phỏng tấn công / BAS (Atomic Red Team, nền tảng DRV thương mại [8][9]) | Đi qua cảm biến thật | Thực hiện hành vi thật (rủi ro trên hệ thống chạy thật), phụ thuộc kho kịch bản có sẵn, **không phủ 1–1 từng luật** |
| Phân tích độ phủ từ dòng lệnh / log có sẵn (ví dụ opseclint [10]) | Trả lời "luật nào khớp dòng lệnh này" | Không sinh hoạt động mới, không so sánh các thiết kế cảm biến |
| Nghiên cứu lựa chọn telemetry của kernel (Houssel và cộng sự, 2026 [1]) | So sánh ptrace, auditd, ftrace, eBPF (LSM, tracepoint, kprobe) về overhead, mất log, TOCTOU | **Không đánh giá luật phát hiện nào chạy được** trên từng lựa chọn; không xét dòng lệnh, tiến trình cha, thư mục làm việc hay tiến trình ngắn |
| Sinh luật Sigma tự động (từ CTI, BAS hoặc LLM [19][20][21]) | Tăng tốc viết luật | Đánh giá chủ yếu về cú pháp/ngữ nghĩa bằng LLM-judge, chưa kiểm khả năng kích hoạt qua cảm biến |
| Chạy luật Sigma trong kernel bằng eBPF (owLSM [14], Sigma→Tracee [15]) | Thực thi luật gần nguồn dữ liệu | Là một *thiết kế cảm biến* nữa, không phải phương pháp đo độ phủ của các thiết kế |

**Khoảng trống:** chưa có phương pháp an toàn, tự động, *theo từng luật*, kiểm chứng end-to-end đường đi
kernel → cảm biến → chuẩn hoá → luật, và chưa có số đo định lượng "độ phủ khai báo so với độ phủ thực" của bộ luật
Linux công khai trên các thiết kế cảm biến phổ biến.

## 4. Mục tiêu

1. Xây dựng phương pháp **tổng hợp thực thi nhân chứng** cho luật Sigma `process_creation`: tạo ra đúng mẫu tiến trình
   mà luật tìm (đường dẫn, argv, tiến trình cha, thư mục, user, login uid) nhưng không thực hiện hành vi nào.
2. Thực thi nhân chứng an toàn trên kernel thật và ghi lại bằng nhiều thiết kế cảm biến đại diện.
3. Đo độ phủ thực của toàn bộ bộ luật Linux `process_creation` của SigmaHQ theo từng thiết kế, và phân loại nguyên nhân
   luật chết.
4. Xây dựng **linter tĩnh theo hợp đồng trường** để dự đoán luật chết trước khi triển khai, và lượng hoá độ tin cậy
   của nó bằng phép đo trên kernel.

## 5. Câu hỏi nghiên cứu

* **RQ1** – Có thể tự động sinh thực thi nhân chứng vô hại cho bao nhiêu phần trăm luật Linux `process_creation`?
* **RQ2** – Cùng một bộ luật, độ phủ thực khác nhau thế nào giữa các thiết kế cảm biến audit và eBPF? Độ phủ kỹ thuật
  ATT&CK mất đi bao nhiêu?
* **RQ3** – Luật chết vì những nguyên nhân nào (thiếu trường, cắt ngắn, chuẩn hoá đường dẫn, mất sự kiện do tiến
  trình ngắn, hành vi kernel không được mô tả…)?
* **RQ4** – Linter tĩnh dựa trên hợp đồng trường dự đoán đúng kết quả đo tới mức nào, và phép đo động phát hiện được
  điều gì mà phân tích tĩnh bỏ sót?

## 6. Đối tượng và phạm vi

* **Luật:** toàn bộ luật `product: linux`, `category: process_creation` trong ba bộ luật của SigmaHQ (luật chính,
  săn tìm, mối đe doạ mới) tại commit ghim trong `data/sigma.lock` [17].
* **Thiết kế cảm biến:** `audit·EXECVE`, `audit·PROCTITLE` (Linux audit), `eBPF·argv trong kernel` (giới hạn chép
  giống bcc execsnoop: 20 tham số × 128 byte [16]), `eBPF + /proc` (agent đọc `/proc` sau khi nhận pid),
  `eBPF·chỉ comm`.
* **Môi trường:** kernel Linux thật (VM thử nghiệm và GitHub-hosted runner trong CI).

## 7. Phương pháp

1. **Tổng hợp nhân chứng** (`witness.py`): điều kiện luật (cây pySigma) → dạng tuyển chuẩn; với mỗi hội, các literal
   dương của cùng trường được gộp thành một giá trị (tiền tố / các đoạn giữa theo thứ tự / hậu tố cho chuỗi wildcard,
   chuỗi sinh từ cây phân tích cho `|re`); giá trị mặc định trung tính cho trường tự do; ưu tiên dòng lệnh không có
   tham số rỗng; nhân chứng chỉ được chấp nhận khi chính luật (kể cả bộ lọc `not`) khớp sự kiện lý tưởng.
2. **Thực thi vô hại** (`runner.py`, `stubs/wexec.c`): mount namespace riêng, overlay trên tmpfs cho tổ tiên gần nhất
   của mỗi đường dẫn cần có; `wexec` vừa là tiến trình cha (đặt login uid, uid, thư mục, rồi `execve`) vừa là tiến trình
   nhân chứng (thoát ngay; biến thể "sống 1,5 s" để tách hiệu ứng thời gian).
3. **Cảm biến**: collector kernel audit qua netlink (bản ghi SYSCALL/EXECVE/CWD/PATH/PROCTITLE) và cảm biến eBPF
   `execwit` (argv chép ở cả tracepoint `sys_enter_execve[at]` lẫn raw tracepoint `sys_enter`, `sched_process_exec`,
   `sched_process_fork`, ring buffer; loader không cần libbpf). Sáu thiết kế được dựng từ hai luồng ghi đồng thời;
   nhân chứng được ghim lần lượt vào từng CPU để tách hành vi theo CPU.
4. **Chấm điểm**: luật có khớp sự kiện mà thiết kế tạo ra cho đúng tiến trình nhân chứng không; nếu không, xác định
   trường hỏng đầu tiên và kiểu hỏng.
5. **Hợp đồng trường và linter tĩnh** (`contract.py`): mô tả hành vi đã được tài liệu hoá của từng thiết kế (đường dẫn
   chuẩn hoá trên hệ merged-`/usr`, PROCTITLE tối đa 128 byte [13], giới hạn argv, mất trường của tiến trình đã thoát,
   tên tác vụ 15 ký tự); dự đoán = luật(hợp đồng(sự kiện lý tưởng)); "chết tĩnh" = không nhân chứng nào sống sót qua
   hợp đồng.
6. **Phân tích bổ sung**: quét giới hạn chép argv của eBPF; phát hiện lỗi nội dung luật không phụ thuộc cảm biến.

## 8. Thực nghiệm

* Chiến dịch chạy hai biến thể (tiến trình thoát ngay / sống 1,5 s) với cả hai cảm biến ghi đồng thời; chỉ bản ghi của
  tiến trình nhân chứng được giữ lại trong `results/campaign/`.
* Chiến dịch được CI chạy lại trên kernel của GitHub runner ở mỗi lần push; mọi con số trong
  [`RESULTS.md`](RESULTS.md) được sinh tự động từ dữ liệu đã commit (`make reproduce`).

## 9. Kết quả đạt được

<!-- RESULTS-SUMMARY:BEGIN -->
<!-- RESULTS-SUMMARY:END -->

## 10. Đóng góp mới

1. **Thực thi nhân chứng**: cách kiểm chứng luật phát hiện vừa đi qua cảm biến thật (khác mô phỏng ở tầng SIEM) vừa
   không thực hiện hành vi tấn công (khác BAS), phủ đúng 1–1 từng luật và chạy được trong CI.
2. **Số đo định lượng** về độ phủ thực của bộ luật Linux công khai trên các thiết kế cảm biến audit/eBPF phổ biến, kèm
   phân loại nguyên nhân (chưa thấy công bố tương tự trong các nguồn đã khảo sát ở mục 3).
3. **Linter hợp đồng trường** có độ tin cậy được kiểm chứng bằng phép đo kernel, dùng ngay được để trả lời "luật nào sẽ
   chết với cảm biến của tôi?" trước khi triển khai.
4. **Bằng chứng tái lập** cho hành vi kernel ít được biết làm hỏng luật: PROCTITLE cũ sau khi tiến trình đổi login uid
   (đã được báo cáo cho dự án audit-kernel [12]), được phương pháp tự động phát hiện; và chương trình BPF gắn vào
   tracepoint `syscalls:sys_enter_execve` không chạy trên runner dùng kernel Ubuntu 7.0.0-1020-azure, phù hợp với lỗi
   backport trong `perf_syscall_enter()` đã được báo cáo [22] – một ví dụ cảm biến mù âm thầm sau cập nhật kernel. Cảm
   biến của đề tài vì thế ghi argv ở cả hai hook và ghim nhân chứng theo CPU để đo được ngay hệ quả lên từng luật.

## 11. Hạn chế, mối đe doạ tính hợp lệ và hướng phát triển

* **Một nhân chứng cho mỗi luật:** chứng minh luật *có thể* kích hoạt qua cảm biến, không phải mọi biến thể tấn công đều
  bị bắt; tỉ lệ báo động giả không nằm trong phạm vi.
* **Tính đại diện của thiết kế cảm biến:** sáu thiết kế là mô hình của các họ công cụ phổ biến, không phải bản thân các
  sản phẩm thương mại; hướng tiếp theo là chạy cùng nhân chứng qua Falco, Tetragon, Tracee, Sysmon for Linux.
* **Phụ thuộc môi trường:** kernel, merged-`/usr`, cấu hình audit; chiến dịch ghi lại kernel đã dùng.
* **Hướng phát triển:** mở rộng sang `file_event`, `network_connection` và luật auditd thô; nhân chứng theo nhiều nhánh
  DNF; kiểm chứng liên tục trong SOC (nhân chứng định kỳ như "canary" phát hiện cảm biến hỏng âm thầm sau khi nâng cấp
  kernel).

## 12. Sản phẩm

* Mã nguồn mở: thư viện và CLI `swit` (tổng hợp, chạy, đánh giá, lint), cảm biến eBPF và loader, collector audit.
* Dữ liệu: nhân chứng cho toàn bộ corpus, bản ghi chiến dịch trên kernel thật, kết quả và hình.
* Tài liệu: thuyết minh này, [`METHOD.md`](METHOD.md), [`RESULTS.md`](RESULTS.md) sinh tự động.

## 13. Tài liệu tham khảo

1. P. R. B. Houssel, O. Levillain, S. Laniepce, N. Dejon, H. Debar. *A Study of Kernel Telemetry Options for
   Security-Oriented Provenance*. arXiv:2608.11418, 08/2026.
2. CardinalOps, báo cáo hiện trạng phát hiện trong SIEM doanh nghiệp (tóm tắt: BetaNews, *Enterprise SIEMs are detecting
   only 21 percent of threat techniques*, 05/06/2025).
3. FOSDEM 2025. *Extracting reliable data for short-lived processes using eBPF for Linux Security Threat Analysis*.
4. Trail of Bits. *Pitfalls of relying on eBPF for security monitoring (and some solutions)*, 25/09/2023.
5. Aqua Security. *Tracee documentation – Secure Tracing and Race Conditions*.
6. J. Dileo (NCC Group). *Some Musings on Common (eBPF) Linux Tracing Bugs*, 06/08/2021.
7. Google Security Operations. *Use event simulation for detection coverage evaluation* (tài liệu sản phẩm).
8. Picus Security. *Detection Rule Validation*; SecureLayer7. *What is detection rule validation?*
9. SCYTHE. *Sigma Regression Testing Pipeline*.
10. opseclint 1.3.0 – detection-coverage report cho dòng lệnh và telemetry auditd (crates.io / docs.rs).
11. Security Onion Documentation. *Sigma Logsource Coverage*.
12. linux-audit/audit-kernel issue #170; R. Guy Briggs. *[PATCH] audit: free proctitle in context so it can be set by
    fork*, LKML, 07/2026.
13. W. Roberts. *audit: Audit proc/<pid>/cmdline aka proctitle* (bản vá kernel, 2014; `MAX_PROCTITLE_AUDIT_LEN` = 128).
14. Cybereason. *owLSM – Sigma Rules Engine inside the Linux Kernel using eBPF* (GitHub, 2026).
15. H. Wittemeier. *Sigma Rule based eBPF Logger for Containerized Environments*. Luận văn thạc sĩ, TH Köln, 2025.
16. iovisor/bcc. *execsnoop* (`ARGSIZE` 128, `--max-args` mặc định 20).
17. SigmaHQ. *Sigma rule repository* (commit 9860d0e, 17/12/2026) và *Sigma specification*.
18. MITRE ATT&CK. *Data Component DC0032 – Process Creation*.
19. A. C. Maiorano. *From Attack Simulation to SIEM Rule: Deterministic Detection-as-Code Synthesis with Probe-Level
    Traceability*. arXiv:2606.05252, 2026.
20. *From Threat Intelligence to Detection: Knowledge-driven Enrichment and Template-based Rule Grounding for Automated
    Sigma Rule Generation* (AUTOSIGMA). arXiv:2608.19011, 2026.
21. *Sigma-Hunter: A Domain-Specific Language Model for Threat Hunting and Detection Engineering*. arXiv:2610.09007, 2026.
22. P. Jung. *[PATCH 7.1.y] Revert "tracing: perf: Fix stale head for perf syscall tracing"* (16/08/2026) và thảo luận
    với S. Rostedt, S. Levin, A. Crequy (báo cáo ảnh hưởng tới kernel Ubuntu 7.0), linux-kernel/stable.
