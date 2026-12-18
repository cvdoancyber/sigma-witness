# Kết quả thực nghiệm

> Tệp này được sinh tự động bằng `swit report` từ `results/*.json`; mọi con số đều tính từ dữ liệu. Chạy lại: `make reproduce` (phần đo trên kernel cần quyền root - xem README).

## 1. Tập luật và thực thi nhân chứng

SigmaHQ commit `9860d0e7c7df`: 145 luật Linux `process_creation` (luật chính (rules/): 123, săn tìm (rules-threat-hunting/): 2, mối đe doạ mới (rules-emerging-threats/): 20). Sinh được nhân chứng cho **145/145** luật; mỗi nhân chứng đã được kiểm bằng chính luật của nó trước khi chạy.

| Trường Sigma | Số luật dùng |
|---|---|
| `Image` | 125 |
| `CommandLine` | 126 |
| `ParentImage` | 17 |
| `ParentCommandLine` | 9 |
| `CurrentDirectory` | 3 |
| `User` | 3 |
| `LogonId` | 2 |

**Lỗi nội dung luật** (không phụ thuộc cảm biến):

- Apache Spark Shell Command Injection - ProcessCreation: `windows_path_separator:ParentImage=*\bash`

_Chưa có kết quả chiến dịch trên kernel (`results/campaign`)._

