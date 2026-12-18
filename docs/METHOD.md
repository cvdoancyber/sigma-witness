# Phương pháp

## 1. Corpus

`swit synth` nạp mọi luật `product: linux` / `category: process_creation` của SigmaHQ (thư mục `rules/`,
`rules-threat-hunting/`, `rules-emerging-threats/`) tại commit ghim trong `data/sigma.lock`, bằng pySigma 2.4.0.
Điều kiện của luật được giữ ở dạng cây (`ConditionAND/OR/NOT`, literal trường–giá trị) đã được pySigma mở rộng:
`contains`/`startswith`/`endswith` thành wildcard, `|all` thành hội, `1 of`/`all of` thành tuyển/hội.

`matcher.py` đánh giá luật trên một sự kiện theo ngữ nghĩa của các backend SIEM: chuỗi không phân biệt hoa thường,
`*`/`?` là wildcard, `|re` là regex không neo, trường vắng mặt không bao giờ khớp một giá trị (nên `not` trên trường
vắng mặt là đúng), `null` khớp trường vắng hoặc rỗng.

## 2. Tổng hợp nhân chứng

1. **DNF.** `dnf()` chuyển cây điều kiện thành danh sách hội các literal `(trường, giá trị, phủ định?)` theo luật De
   Morgan (tối đa 20 000 hội).
2. **Giải từng trường.** Với mỗi hội, các literal dương của cùng một trường được gộp:
   * chuỗi wildcard → (neo đầu?, các đoạn, neo cuối?); tiền tố dài nhất phải nhất quán với các tiền tố khác, tương tự
     hậu tố; các đoạn giữa giữ thứ tự trong từng mẫu;
   * dòng lệnh được ghép "thông minh": hai đoạn cùng cần một khoảng trắng thì dùng chung; không tạo tham số rỗng (nếu
     cần khoảng trắng ở cuối thì thêm tham số đệm `x`); nếu luật không neo đầu, `argv[0]` là tên tệp ảnh;
   * `|re` → chuỗi sinh từ cây phân tích regex của Python (`regexgen.py`), kiểm lại bằng `re.search`;
   * số, boolean, `null`, `exists` được xử lý trực tiếp.
3. **Giá trị mặc định trung tính.** Ảnh tự do → `/usr/local/bin/wtool`; cha tự do → `/usr/local/libexec/swit/wlaunch`;
   thư mục → `/`; user → `root`. Đường dẫn chỉ được đặt dưới một thư mục cấp một chuẩn FHS, để kết quả tổng hợp không
   phụ thuộc máy chạy.
4. **Chấp nhận.** Sự kiện lý tưởng chỉ được nhận khi chính luật – kể cả các bộ lọc `not` – khớp nó, và khi nó thực thi
   được (đường dẫn đặt được, user tồn tại, login uid là số).

## 3. Thực thi vô hại

`runner.py` cho mỗi nhân chứng:

1. `fork()`; tiến trình con tự ghim vào CPU thứ *i* mod số CPU (nhân chứng thứ *i*), `unshare(CLONE_NEWNS)`, đặt mọi
   mount thành private, mount tmpfs làm vùng nháp;
2. tính tập *gốc overlay* tối thiểu: tổ tiên đang tồn tại gần nhất của thư mục chứa ảnh, ảnh cha và thư mục làm việc
   (bỏ các gốc nằm trong gốc khác; không bao giờ overlay `/`); mount overlay `lowerdir=gốc, upperdir/workdir trên tmpfs`;
3. ghi bản sao `wexec` vào đường dẫn ảnh và ảnh cha *bên trong namespace*, tạo thư mục làm việc;
4. `execve(ảnh cha, argv cha)` với hai pipe: fd 3 chứa công việc, fd 4 nhận pid con.

`wexec` (C, liên kết tĩnh) ở chế độ cha: đọc công việc, `fork()`, ở tiến trình con ghi `/proc/self/loginuid` nếu cần,
`chdir`, `setuid`, rồi `execve(ảnh, argv)`; báo pid, chờ con. Ở chế độ nhân chứng (fd 3 đóng): thoát 0 ngay, hoặc ngủ
1,5 s nếu fd 5 mở (biến thể "sống lâu"). Không tệp nào xuất hiện trên hệ thống tệp của máy chủ; kiểm thử
`test_runner_is_isolated` xác nhận điều này.

## 4. Cảm biến và sáu thiết kế

| Luồng thô | Nguồn |
|---|---|
| `audit` | Collector netlink đăng ký làm audit daemon, nâng backlog, cài `-a always,exit -F arch=b64 -S execve,execveat`, ghi nguyên văn bản ghi SYSCALL / EXECVE / CWD / PATH / PROCTITLE |
| `ebpf` | `execwit.bpf.c`: chép tên tệp và tối đa 32 × 256 byte argv trong kernel ở **hai hook** – tracepoint `syscalls:sys_enter_execve[at]` và raw tracepoint `raw_syscalls:sys_enter` (lọc số hiệu execve/execveat, đọc tham số từ `pt_regs`); `sched_process_exec` (pid, pid cũ, uid, comm, `bprm->filename`); `sched_process_fork` (cha → con). Mỗi bản ghi mang CPU sinh ra nó; map `counters` đếm bản ghi đã gửi/bị mất và lần chép bộ nhớ người dùng thất bại; user space chụp `/proc/<pid>` ngay khi nhận bản ghi exec |

Bộ nạp `bpfload.py` tự phân tích ELF (map kiểu legacy trong section `maps`, chương trình `tracepoint/*` và
`raw_tracepoint/*`, relocation `ld_imm64` tới map), tạo map, nạp chương trình, gắn tracepoint qua perf event mở trên
CPU 0 (như libbpf) và raw tracepoint bằng `BPF_RAW_TRACEPOINT_OPEN` – không cần libbpf hay BTF. Offset `child_pid` của
`sched_process_fork` được đọc từ tracefs vì định dạng tracepoint này đã đổi giữa các kernel. Trong lúc đo, `BPF_ENABLE_STATS`
bật bộ đếm số lần chạy và thời gian chạy của từng chương trình; số liệu này cùng map `counters` được ghi vào
`campaign.json`.

| Thiết kế | Image | CommandLine | Parent* | CurrentDirectory | LogonId |
|---|---|---|---|---|---|
| audit·EXECVE | `exe` (đường dẫn đã giải symlink) | tham số EXECVE | bảng tiến trình của chính luồng | CWD | auid |
| audit·PROCTITLE | như trên | PROCTITLE (≤ 128 byte, NUL → dấu cách) | như trên | CWD | auid |
| eBPF·argv (tracepoint syscall) | tên tệp truyền cho execve | argv từ hook `sys_enter_execve[at]`, 20 × 128 byte | từ bản ghi fork/exec | – | – |
| eBPF·argv (raw sys_enter) | như trên | argv từ hook `raw_syscalls:sys_enter`, 20 × 128 byte | như trên | – | – |
| eBPF + /proc | `/proc/<pid>/exe` | `/proc/<pid>/cmdline` | `/proc/<ppid>/…` | `/proc/<pid>/cwd` | `/proc/<pid>/loginuid` |
| eBPF·chỉ comm | tên tác vụ (15 ký tự) | – | tên tác vụ của cha | – | – |

## 5. Chấm điểm và nguyên nhân

Với mỗi luật, thiết kế và biến thể: lấy sự kiện của đúng pid nhân chứng (ghi nhận từ fd 4) và chạy luật. Nếu luật
không kích hoạt, so từng trường luật dùng với sự kiện lý tưởng theo thứ tự cố định; trường hỏng đầu tiên quyết định
nguyên nhân: `event_missing`, `unavailable` (thiết kế không cung cấp trường), `record_lost` (hợp đồng nói có trường nhưng
bản ghi mang nó không tới), `truncated`, `path_canonicalised`, `task_name_only`, `value_differs`. Với cảm biến eBPF, bảng
"hook theo CPU" cho biết mỗi nhân chứng (theo CPU nó chạy) có bản ghi argv từ hook nào.

## 6. Hợp đồng trường và linter tĩnh

`contract.apply(sự kiện, thiết kế)` biến sự kiện lý tưởng thành sự kiện mà thiết kế *được kỳ vọng* tạo ra theo hành vi
đã được tài liệu hoá (bảng ở mục 4, thêm quy ước merged-`/usr`: `/bin`, `/sbin`, `/lib*` → `/usr/...`).
*Dự đoán* cho một nhân chứng = luật(apply(sự kiện lý tưởng)); với thiết kế đọc `/proc`, biến thể tiến trình ngắn dùng
trường hợp xấu nhất (tiến trình đã thoát khi `/proc` được đọc). *Chết tĩnh* = tổng hợp nhân chứng với điều kiện bổ sung
"sự kiện còn khớp sau apply" thất bại ngay cả trong trường hợp tốt nhất của thiết kế (tối đa 64 hội DNF mỗi luật), tức
luật không bao giờ kích hoạt được qua thiết kế đó. Linter còn báo lỗi nội dung luật không phụ thuộc cảm biến (ví dụ dấu
`\` kiểu Windows trong trường đường dẫn).

## 7. Mối đe doạ tính hợp lệ

* *Nội tại:* nhân chứng tối thiểu có thể khác hoạt động thật (ví dụ tham số đệm); đã ưu tiên dạng dòng lệnh không tham số
  rỗng và kiểm từng nhân chứng bằng chính luật. Mỗi luật được đo bằng một nhân chứng.
* *Cấu trúc:* sáu thiết kế là mô hình của họ công cụ, không phải sản phẩm cụ thể.
* *Ngoại tại:* kết quả gắn với kernel và cấu hình đã ghi trong `results/campaign/campaign.json`; CI đo lại trên kernel
  của runner ở mỗi lần push.
