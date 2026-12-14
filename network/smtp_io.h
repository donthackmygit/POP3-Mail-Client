#ifndef SMTP_IO_H
#define SMTP_IO_H

#include "../utils/mail_error.h"

typedef struct SmtpIO SmtpIO;

SmtpIO *smtp_io_open(const char *host, unsigned short port, MailError *error);
int smtp_io_starttls(SmtpIO *io, const char *host);
int smtp_io_auth_allowed(const SmtpIO *io);
int smtp_io_send(SmtpIO *io, const char *data, size_t len);
int smtp_io_readline(SmtpIO *io, char *line, size_t capacity);
void smtp_io_close(SmtpIO *io);

#endif
