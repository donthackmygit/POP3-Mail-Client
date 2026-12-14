# Gửi email nội bộ bằng C

Phần của Hiếu trong đề tài 2 gồm giao diện soạn thư, SMTP client qua TCP, tạo MIME và mã hóa, giải mã Base64. Có thể chạy riêng phần gửi hoặc gọi từ menu POP3 của Hải.

## Chạy với user1 và user2

Cần GCC và GNU Make. Chạy trong thư mục có `Makefile`.

**Linux hoặc WSL**

```sh
make
./smtp_client
```

**Windows với MinGW-w64**

```powershell
mingw32-make
.\smtp_client.exe
```

Mặc định chương trình kết nối SMTP tại `127.0.0.1:25` và thêm miền `localhost` cho tên tài khoản viết tắt. Đây là giá trị mặc định của client. Hãy chọn địa chỉ và miền mà dịch vụ SMTP của máy chủ nội bộ thực sự nhận thư. Dovecot phục vụ phần đọc thư qua POP3. Phần gửi cần một dịch vụ SMTP như Postfix có thể chuyển thư vào các hộp thư đó.

Ví dụ nếu máy chủ nhận thư cho miền `test.local` trên cổng 25, dùng lệnh sau.

```sh
./smtp_client --host 127.0.0.1 --port 25 --domain test.local
```

1. Nhập `user1` ở ô người gửi. Có thể nhập địa chỉ đầy đủ như `user1@test.local`.
2. Chọn `1` để gửi văn bản hoặc `2` để đính kèm tệp. Nhập `user2` ở ô người nhận. Tên viết tắt dùng cùng miền với người gửi.
3. Nhập tiêu đề và nội dung nhiều dòng. Gõ `.` trên dòng riêng để kết thúc. Gõ `..` để viết một dòng chỉ có dấu chấm. Có thể để trống nội dung khi gửi tệp.
4. Với lựa chọn `2`, nhập mỗi đường dẫn trên một dòng, kể cả khi tên có dấu cách. Nhấn Enter trên dòng trống sau tệp cuối. Dùng đường dẫn theo môi trường chạy chương trình, ví dụ `/mnt/g/Downloads/Báo cáo.pdf` trong WSL hoặc `G:\Downloads\Báo cáo.pdf` trên Windows.
5. Nhập `y` để gửi. Chọn `3` để đổi tài khoản gửi hoặc `0` để thoát.

## Xác thực SMTP

- Nếu SMTP cho phép gửi nội bộ từ máy cục bộ, dùng lệnh mặc định.
- Nếu SMTP yêu cầu đăng nhập, thêm `--auth`. Chương trình lấy phần trước `@` làm tên đăng nhập và hỏi mật khẩu ở terminal với chế độ ẩn. Máy chủ cần hỗ trợ AUTH PLAIN hoặc LOGIN.
- Với kết nối cần STARTTLS, biên dịch với OpenSSL (trên Ubuntu cần `libssl-dev`) và dùng tên máy chủ khớp chứng chỉ. Ví dụ dưới đây dùng cổng 587 và miền minh họa.

```sh
make TLS=1
./smtp_client --host mail.test.local --port 587 --domain test.local --starttls --auth
```

Nếu dùng CA nội bộ, đặt `SSL_CERT_FILE` trỏ đến tệp PEM chứa CA tin cậy. Chương trình chỉ cho phép gửi mật khẩu trên kết nối loopback hoặc sau khi xác minh TLS thành công. Tùy chọn `--starttls` yêu cầu máy chủ hỗ trợ nâng cấp kết nối SMTP. Client chưa hỗ trợ TLS ngầm định trên cổng 465.

## Ghép với menu POP3

Giữ một hàm `main` của nhóm. Liên kết các tệp trong biến `SOURCES` của Makefile trừ `main.c` chạy riêng ở đây. Nếu dùng OpenSSL trên Linux, giữ xử lý `SIGPIPE` như trong `main.c`.

```c
#include "ui/compose.h"

/* Trong menu sau khi đăng nhập POP3, sender là địa chỉ đầy đủ của tài khoản. */
void send_from_menu(const char *sender, int with_files)
{
    SmtpConfig smtp = {.host = "127.0.0.1", .port = 25};
    compose_mail(&smtp, sender, with_files);
}
```

Truyền `with_files = 0` cho thư thường hoặc `1` cho thư đính kèm. Nếu cần AUTH, đặt thêm `smtp.username` và để `smtp.password = NULL` để giao diện hỏi mật khẩu. Có thể dùng trực tiếp `smtp_send()` trong `network/smtp_client.h` khi đã có dữ liệu `MailMessage` từ giao diện khác.

- `SMTP_ACCEPTED` nghĩa là máy chủ đã trả mã 250 sau DATA. Để xác nhận thư đến đích, mở hộp thư của người nhận.
- `SMTP_UNCONFIRMED` nghĩa là client mất phản hồi sau khi gửi xong dữ liệu. Kiểm tra hộp thư trước khi gửi lại để tránh trùng thư.
- `SMTP_FAILED` đi kèm lý do trong `MailError.text`.

Phần đọc thư có thể dùng `base64_decode()` từ `utils/base64.h`. Hàm chấp nhận các dòng Base64 phân cách bằng CRLF. Khi lưu tệp nhị phân, ghi đúng `written` byte. Tiêu đề UTF-8 dùng encoded-word dạng `=?UTF-8?B?...?=`, tên tệp UTF-8 dùng `filename*=UTF-8''...` với các byte mã hóa theo phần trăm. Nội dung văn bản dùng `7bit` hoặc `base64` theo giá trị `Content-Transfer-Encoding` của từng phần MIME.

## Kịch bản demo của nhóm

Gửi một thư tiếng Việt từ `user1` đến `user2`, sau đó gửi một thư kèm PDF và ảnh có tên chứa khoảng trắng. Đăng nhập lại POP3 bằng `user2`, đối chiếu tiêu đề, nội dung và tên tệp. So sánh SHA-256 của từng tệp tải về với tệp gốc bằng `sha256sum` hoặc `Get-FileHash`.

Các tình huống lỗi cần phân biệt gồm địa chỉ sai, đường dẫn không tồn tại, SMTP từ chối người nhận, sai mật khẩu và thư lớn hơn giới hạn `SIZE`. Giới hạn này tính cả phần đầu thư, các dòng MIME và dữ liệu sau mã hóa Base64.
