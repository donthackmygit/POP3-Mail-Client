#ifndef MIME_WRITER_H
#define MIME_WRITER_H

#include "message.h"
#include "../utils/mail_error.h"
#include <stdint.h>

typedef struct MimeMessage MimeMessage;

/* Mỗi lần gọi chuyển một dòng chưa có CRLF. SMTP tự xử lý dấu chấm đầu dòng. */
typedef int (*MimeLineWriter)(void *context, const char *line, size_t length);

MimeMessage *mime_prepare(const MailMessage *message, MailError *error);
uint64_t mime_size(const MimeMessage *mime);
int mime_write(MimeMessage *mime, MimeLineWriter writer, void *context,
               MailError *error);
void mime_free(MimeMessage *mime);

#endif
