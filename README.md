# POP3 Mail Client bằng C

Ứng dụng quản lý email trên giao diện console (viết bằng C11), giao tiếp với Mail Server nội bộ qua TCP Socket gồm đầy đủ hai luồng:
- **Nhận email (POP3)**: kết nối TCP/POP3S/STLS, đăng nhập (`USER`/`PASS`), xem danh sách hộp thư (`STAT`/`LIST`/`TOP`), đọc nội dung email (`RETR`), phân tích header/body/MIME (hỗ trợ UTF-8 RFC 2047, RFC 2231, HTML, `multipart/*`), giải mã Base64 / Quoted-Printable và tải tệp đính kèm an toàn.
- **Gửi email (SMTP)**: giao diện soạn thư, kết nối SMTP qua TCP/STARTTLS, xác thực `AUTH PLAIN`/`LOGIN`, kiểm tra `SIZE`, tạo MIME 1.0 kèm nhiều tệp đính kèm và mã hóa Base64.

## Cấu trúc thư mục

- `main.c` — Điểm vào ứng dụng, màn hình đăng nhập POP3 và menu chức năng tích hợp.
- `network/pop3_client.c`, `network/pop3_client.h` — POP3 client qua TCP Socket (hỗ trợ tùy chọn POP3S/STLS khi biên dịch với `TLS=1`).
- `network/smtp_client.c`, `network/smtp_client.h`, `network/smtp_io.c`, `network/smtp_io.h` — SMTP client và lớp TCP/TLS I/O.
- `email/email_parser.c`, `email/email_parser.h` — Phân tích header, body (văn bản/HTML) và cấu trúc MIME multipart.
- `email/attachment.c`, `email/attachment.h` — Chuẩn hóa tên tệp (chống path traversal), xử lý trùng tên không ghi đè ngoài ý muốn, giải mã và lưu tệp nhị phân.
- `email/mime_writer.c`, `email/mime_writer.h`, `email/message.h` — Tạo nội dung email chuẩn MIME khi gửi.
- `ui/compose.c`, `ui/compose.h` — Giao diện console soạn thư và đính kèm tệp.
- `utils/base64.c`, `utils/base64.h`, `utils/mail_error.h` — Mã hóa/giải mã Base64, quản lý lỗi và xóa vùng nhớ mật khẩu.

## Biên dịch và chạy

Cần GCC và GNU Make. Chạy trong thư mục chứa `Makefile`.

**Linux hoặc WSL**

```sh
make
./mail_client
```

**Windows (MinGW / MinGW-w64)**

```powershell
mingw32-make
.\mail_client.exe
```

**Biên dịch kèm OpenSSL (cho POP3S, STLS, SMTP STARTTLS)**

```sh
make TLS=1
```

## Tùy chọn dòng lệnh

Mặc định chương trình kết nối POP3 tại `127.0.0.1:110`, SMTP tại `127.0.0.1:25`, miền `localhost`, lưu tệp đính kèm vào thư mục `downloads/`.

Ví dụ kết nối tới Mail Server nội bộ miền `test.local`:

```sh
./mail_client --pop3-host 127.0.0.1 --pop3-port 110 --smtp-host 127.0.0.1 --smtp-port 25 --domain test.local
```

Các cờ hỗ trợ:
- `--pop3-host HOST`, `--pop3-port PORT`: Địa chỉ và cổng POP3 Server.
- `--smtp-host HOST`, `--smtp-port PORT`: Địa chỉ và cổng SMTP Server.
- `--domain DOMAIN`: Miền mặc định cho tên tài khoản viết tắt (ví dụ `user1` -> `user1@test.local`).
- `--downloads DIR`: Thư mục lưu tệp đính kèm tải về (mặc định `downloads`).
- `--smtp-auth`: Dùng tài khoản đang đăng nhập để xác thực SMTP (`AUTH PLAIN`/`LOGIN`).
- `--starttls`: Bắt buộc nâng cấp kết nối SMTP lên TLS.
- `--pop3s` / `--stls`: Bật TLS ngầm định (mặc định cổng 995) hoặc nâng cấp `STLS` cho POP3.

## Luồng sử dụng

1. Chạy chương trình và đăng nhập bằng tài khoản POP3 (ví dụ `user1`, mật khẩu nhập ở chế độ ẩn).
2. Chọn chức năng trong menu chính:
   - `1`: Xem danh sách email (INBOX).
   - `2`: Chọn số thứ tự để đọc chi tiết email (và có thể tải tệp đính kèm ngay).
   - `3`: Tải tệp đính kèm từ email về thư mục `downloads/` (hỏi xử lý nếu trùng tên tệp, hỗ trợ tự động đổi tên `ten (1).ext`).
   - `4`: Gửi email văn bản qua SMTP.
   - `5`: Gửi email kèm một hoặc nhiều tệp đính kèm qua SMTP.
   - `6`: Đăng xuất (`QUIT`) để chuyển sang tài khoản khác (ví dụ `user2`).
   - `0`: Thoát chương trình.
