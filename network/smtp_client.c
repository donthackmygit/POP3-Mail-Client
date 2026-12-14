#include "smtp_client.h"
#include "smtp_io.h"
#include "../email/mime_writer.h"
#include "../utils/base64.h"

#include <ctype.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#define strcasecmp _stricmp
#else
#include <strings.h>
#endif

typedef struct {
    int starttls, plain, login, size;
    uint64_t limit;
} Extensions;

typedef struct {
    SmtpIO *io;
    MailError *error;
    Extensions features;
    char reply[1024];
} Session;

static void parse_feature(Extensions *features, char *text)
{
    char *name = strtok(text, " \t=");
    if (!name)
        return;
    if (!strcasecmp(name, "STARTTLS")) {
        features->starttls = 1;
    } else if (!strcasecmp(name, "SIZE")) {
        features->size = 1;
        char *limit = strtok(NULL, " \t");
        if (limit && isdigit((unsigned char)*limit))
            features->limit = strtoull(limit, NULL, 10);
    } else if (!strcasecmp(name, "AUTH")) {
        char *method;
        while ((method = strtok(NULL, " \t")) != NULL) {
            if (!strcasecmp(method, "PLAIN")) features->plain = 1;
            if (!strcasecmp(method, "LOGIN")) features->login = 1;
        }
    }
}

/* 250-... báo còn dòng tiếp theo, 250 ... kết thúc phản hồi EHLO. */
static int read_reply(Session *session, int ehlo)
{
    int code = 0;
    char *line = session->reply;
    for (int i = 0; i < 100; ++i) {
        if (smtp_io_readline(session->io, line, sizeof session->reply))
            return -1;
        if (!isdigit((unsigned char)line[0]) || !isdigit((unsigned char)line[1]) ||
            !isdigit((unsigned char)line[2]) ||
            (line[3] && line[3] != ' ' && line[3] != '-'))
            return mail_fail(session->error, "Phản hồi SMTP không có mã hợp lệ.");
        int current = (line[0] - '0') * 100 + (line[1] - '0') * 10 + line[2] - '0';
        if (current < 200 || current > 599 || (code && code != current))
            return mail_fail(session->error, "Mã phản hồi SMTP không nhất quán.");
        code = current;
        int more = line[3] == '-';
        if (ehlo && code == 250 && line[3])
            parse_feature(&session->features, line + 4);
        if (!more)
            return code;
    }
    return mail_fail(session->error, "Máy chủ trả về quá nhiều dòng phản hồi.");
}

static int rejected(Session *s, const char *step, int code)
{
    if (code < 0)
        return -1;
    /* Không in phản hồi AUTH vì có thể chứa thông tin xác thực. */
    if (!strcmp(step, "AUTH"))
        return mail_fail(s->error, "Xác thực SMTP thất bại (mã %d).", code);
    if (code == 530)
        return mail_fail(s->error, "%s bị từ chối (530). Kiểm tra --auth và --starttls.", step);
    for (char *p = s->reply; *p; ++p)
        if ((unsigned char)*p < 32 || *p == 127)
            *p = ' ';
    return mail_fail(s->error, "%s bị từ chối. Máy chủ trả về %.380s", step, s->reply);
}

static int expect(Session *s, const char *step, int wanted)
{
    int code = read_reply(s, !strcmp(step, "EHLO"));
    if (code == wanted || (!strcmp(step, "RCPT TO") && (code == 251 || code == 252)))
        return 0;
    return rejected(s, step, code);
}

static int command(Session *s, const char *step, int wanted, const char *format, ...)
{
    char buffer[1024];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(buffer, sizeof buffer - 2, format, args);
    va_end(args);
    if (n < 0 || (size_t)n >= sizeof buffer - 2)
        return mail_fail(s->error, "Lệnh %s quá dài.", step);
    buffer[n++] = '\r';
    buffer[n++] = '\n';
    int status = smtp_io_send(s->io, buffer, (size_t)n);
    mail_clear_secret(buffer, (size_t)n);
    if (status)
        return -1;
    return expect(s, step, wanted);
}

static int auth_plain(Session *s, const char *user, const char *password)
{
    /* SASL PLAIN = NUL + username + NUL + password. */
    unsigned char raw[512];
    char encoded[685];
    size_t u = strlen(user), p = strlen(password);
    raw[0] = 0;
    memcpy(raw + 1, user, u);
    raw[u + 1] = 0;
    memcpy(raw + u + 2, password, p);
    int result = base64_encode(raw, u + p + 2, encoded, sizeof encoded);
    mail_clear_secret(raw, sizeof raw);
    if (result)
        return mail_fail(s->error, "Không mã hóa được thông tin AUTH.");
    result = command(s, "AUTH", 235, "AUTH PLAIN %s", encoded);
    mail_clear_secret(encoded, sizeof encoded);
    return result;
}

static int auth_login_field(Session *s, const char *field, int wanted)
{
    char encoded[341];
    if (base64_encode(field, strlen(field), encoded, sizeof encoded))
        return mail_fail(s->error, "Không mã hóa được thông tin AUTH.");
    int result = command(s, "AUTH", wanted, "%s", encoded);
    mail_clear_secret(encoded, sizeof encoded);
    return result;
}

static int handshake(Session *s, const SmtpConfig *config)
{
    if (expect(s, "Lời chào SMTP", 220) || command(s, "EHLO", 250, "EHLO localhost"))
        return -1;
    if (config->starttls) {
        if (!s->features.starttls)
            return mail_fail(s->error, "Máy chủ không cung cấp STARTTLS.");
        if (command(s, "STARTTLS", 220, "STARTTLS") || smtp_io_starttls(s->io, config->host))
            return -1;
        /* Danh sách khả năng có thể thay đổi sau khi nâng cấp kết nối. */
        s->features = (Extensions){0};
        if (command(s, "EHLO", 250, "EHLO localhost"))
            return -1;
    }
    if (!config->username)
        return 0;
    if (!smtp_io_auth_allowed(s->io))
        return mail_fail(s->error, "Cần --starttls để gửi mật khẩu ngoài máy cục bộ.");
    if (s->features.plain)
        return auth_plain(s, config->username, config->password);
    if (s->features.login) {
        if (command(s, "AUTH", 334, "AUTH LOGIN") ||
            auth_login_field(s, config->username, 334))
            return -1;
        return auth_login_field(s, config->password, 235);
    }
    return mail_fail(s->error, "Máy chủ không cung cấp AUTH PLAIN/LOGIN ở phiên này.");
}

static int envelope(Session *s, const MailMessage *mail, uint64_t size)
{
    if (s->features.limit && size > s->features.limit)
        return mail_fail(s->error, "Thư có %" PRIu64 " byte, vượt giới hạn %" PRIu64
                         " byte của máy chủ.", size, s->features.limit);
    if (s->features.size) {
        if (command(s, "MAIL FROM", 250, "MAIL FROM:<%s> SIZE=%" PRIu64, mail->from, size))
            return -1;
    } else if (command(s, "MAIL FROM", 250, "MAIL FROM:<%s>", mail->from)) {
        return -1;
    }
    if (command(s, "RCPT TO", 250, "RCPT TO:<%s>", mail->to))
        return -1;
    return command(s, "DATA", 354, "DATA");
}

typedef struct {
    SmtpIO *io;
    char data[16384];
    size_t used;
} DataBuffer;

static int flush_data(DataBuffer *buffer)
{
    if (smtp_io_send(buffer->io, buffer->data, buffer->used))
        return -1;
    buffer->used = 0;
    return 0;
}

/* SMTP dot-stuffing. Chỉ một dòng "." do client chèn mới kết thúc DATA. */
static int send_line(void *context, const char *line, size_t length)
{
    DataBuffer *buffer = context;
    if (buffer->used + length + 3 > sizeof buffer->data && flush_data(buffer))
        return -1;
    if (length && line[0] == '.')
        buffer->data[buffer->used++] = '.';
    memcpy(buffer->data + buffer->used, line, length);
    buffer->used += length;
    buffer->data[buffer->used++] = '\r';
    buffer->data[buffer->used++] = '\n';
    return 0;
}

SmtpStatus smtp_send(const SmtpConfig *config, const MailMessage *message, MailError *error)
{
    MailError fallback;
    if (!error)
        error = &fallback;
    error->text[0] = '\0';
    if (!config || !config->host || !*config->host || !config->port) {
        mail_fail(error, "Thiếu địa chỉ hoặc cổng SMTP.");
        return SMTP_FAILED;
    }
    if ((config->username || config->password) &&
        (!config->username || !*config->username || !config->password ||
         !*config->password || strlen(config->username) > 255 || strlen(config->password) > 255)) {
        mail_fail(error, "Tên đăng nhập và mật khẩu SMTP phải dài từ 1 đến 255 byte.");
        return SMTP_FAILED;
    }
#ifndef SMTP_WITH_TLS
    if (config->starttls) {
        mail_fail(error, "Cần biên dịch với make TLS=1 để dùng STARTTLS.");
        return SMTP_FAILED;
    }
#endif
    MimeMessage *mime = mime_prepare(message, error);
    if (!mime)
        return SMTP_FAILED;

    SmtpStatus result = SMTP_FAILED;
    Session s = {.error = error};
    s.io = smtp_io_open(config->host, config->port, error);
    if (!s.io || handshake(&s, config) || envelope(&s, message, mime_size(mime)))
        goto done;

    DataBuffer buffer = {.io = s.io};
    if (mime_write(mime, send_line, &buffer, error) || flush_data(&buffer))
        goto done;  /* Đóng socket ngay, tránh gửi một phần thư. */

    if (smtp_io_send(s.io, ".\r\n", 3))
        goto done;
    int code = read_reply(&s, 0);
    if (code == 250) {
        /* Lỗi QUIT sau 250 không làm mất hiệu lực xác nhận tiếp nhận thư. */
        result = SMTP_ACCEPTED;
        command(&s, "QUIT", 221, "QUIT");
        error->text[0] = '\0';
    } else if (code < 0) {
        result = SMTP_UNCONFIRMED;
        mail_fail(error, "Chưa nhận được xác nhận sau DATA. Kiểm tra hộp thư trước khi gửi lại.");
    } else {
        rejected(&s, "Nội dung thư", code);
    }

done:
    smtp_io_close(s.io);
    mime_free(mime);
    return result;
}
