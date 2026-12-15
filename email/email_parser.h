#ifndef EMAIL_PARSER_H
#define EMAIL_PARSER_H

#include "../utils/mail_error.h"
#include <stddef.h>

typedef struct {
    char *filename;
    char *content_type;
    char *transfer_encoding;
    const char *raw_data;  /* Trỏ vào buffer email thô do bên gọi giữ */
    size_t raw_len;
} EmailAttachment;

typedef struct {
    char *from;
    char *to;
    char *subject;
    char *date;
    char *body_text;
    char *body_html;
    int is_html_only;
    EmailAttachment *attachments;
    size_t attachment_count;
} ParsedEmail;

/* Chỉ phân tích phần header (From, To, Subject, Date) cho danh sách INBOX. */
int email_parse_headers(const char *raw, size_t raw_len, ParsedEmail *out);

/* Phân tích đầy đủ header, body (text/HTML) và cấu trúc MIME multipart.
 * Lưu ý: buffer raw phải còn hợp lệ cho tới khi gọi email_free(out) nếu dùng attachments. */
int email_parse(const char *raw, size_t raw_len, ParsedEmail *out, MailError *error);

/* Giải phóng toàn bộ bộ nhớ do email_parse / email_parse_headers cấp phát. */
void email_free(ParsedEmail *email);

/* Giải mã Quoted-Printable. Truyền out = NULL để tính kích thước cần cấp phát. */
int email_decode_quoted_printable(const char *in, size_t in_len,
                                  unsigned char *out, size_t capacity,
                                  size_t *written);

/* Loại bỏ thẻ HTML cơ bản để hiển thị dễ đọc trên console. Bên gọi free(). */
char *email_strip_html(const char *html);

#endif
