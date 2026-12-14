#ifndef SMTP_CLIENT_H
#define SMTP_CLIENT_H

#include "../email/message.h"
#include "../utils/mail_error.h"

typedef struct {
    const char *host;
    unsigned short port;
    int starttls;          /* 1 = bắt buộc STARTTLS và xác minh chứng chỉ */
    const char *username;  /* Cả hai bằng NULL nếu SMTP nội bộ không cần AUTH */
    const char *password;
} SmtpConfig;

typedef enum {
    SMTP_FAILED = -1,
    SMTP_ACCEPTED = 0,
    SMTP_UNCONFIRMED = 1  /* Đã gửi dấu kết thúc DATA nhưng mất phản hồi */
} SmtpStatus;

/* Mỗi lần gọi mở một phiên SMTP. Bên gọi sở hữu toàn bộ dữ liệu đầu vào.
 * Chỉ SMTP_ACCEPTED xác nhận máy chủ đã tiếp nhận thư. */
SmtpStatus smtp_send(const SmtpConfig *config, const MailMessage *message,
                     MailError *error);

#endif
