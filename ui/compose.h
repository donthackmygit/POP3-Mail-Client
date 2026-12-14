#ifndef MAIL_COMPOSE_H
#define MAIL_COMPOSE_H

#include "../network/smtp_client.h"

/* Gọi từ menu sau khi đã biết địa chỉ của người gửi.
 * Nếu có username và password = NULL, giao diện sẽ hỏi mật khẩu SMTP. */
void compose_mail(const SmtpConfig *config, const char *from, int with_files);

int prompt_address(const char *prompt, const char *domain, char address[256]);
int prompt_line(const char *prompt, char *out, size_t capacity);

#endif
