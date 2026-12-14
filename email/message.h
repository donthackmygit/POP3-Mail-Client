#ifndef MAIL_MESSAGE_H
#define MAIL_MESSAGE_H

#include <stddef.h>

/* Địa chỉ đầy đủ, tiêu đề và nội dung UTF-8. Mỗi đường dẫn trỏ tới một tệp. */
typedef struct {
    const char *from;
    const char *to;
    const char *subject;
    const char *body;
    const char *const *attachments;
    size_t attachment_count;
} MailMessage;

int mail_address_valid(const char *address);

#endif
