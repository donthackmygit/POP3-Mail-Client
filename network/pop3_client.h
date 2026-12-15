#ifndef POP3_CLIENT_H
#define POP3_CLIENT_H

#include "../utils/mail_error.h"
#include <stddef.h>
#include <stdint.h>

typedef struct Pop3Client Pop3Client;

typedef struct {
    const char *host;
    unsigned short port;
    int use_tls;  /* 1 = POP3S (TLS ngầm định, thường cổng 995) */
    int stls;     /* 1 = nâng cấp kết nối bằng lệnh STLS */
} Pop3Config;

typedef struct {
    unsigned int index;
    uint64_t size;
} Pop3MailInfo;

/* Kết nối TCP (và TLS nếu cấu hình) tới POP3 Server, đọc lời chào +OK. */
Pop3Client *pop3_connect(const Pop3Config *config, MailError *error);

/* Xác thực tài khoản bằng lệnh USER và PASS. */
int pop3_login(Pop3Client *client, const char *username, const char *password,
               MailError *error);

/* Gửi STAT để lấy số lượng email và tổng dung lượng hộp thư. */
int pop3_stat(Pop3Client *client, size_t *count, uint64_t *total_bytes,
              MailError *error);

/* Gửi LIST để lấy danh sách (số thứ tự, kích thước). Bên gọi free(*items). */
int pop3_list(Pop3Client *client, Pop3MailInfo **items, size_t *count,
              MailError *error);

/* Gửi TOP <index> <lines> để lấy nhanh header (và tối đa lines dòng body).
 * Bên gọi free(*out_data). Trả về -1 nếu server không hỗ trợ hoặc lỗi. */
int pop3_top(Pop3Client *client, unsigned int index, unsigned int lines,
             char **out_data, size_t *out_len, MailError *error);

/* Gửi RETR <index> để tải toàn bộ nội dung thô của email (đã bỏ dot-stuffing).
 * Bên gọi free(*out_data). */
int pop3_retr(Pop3Client *client, unsigned int index,
              char **out_data, size_t *out_len, MailError *error);

/* Kiểm tra kết nối còn mở hay không. */
int pop3_is_connected(const Pop3Client *client);

/* Gửi QUIT, đóng kết nối và giải phóng tài nguyên. */
int pop3_quit(Pop3Client *client, MailError *error);

/* Đóng kết nối ngay không gửi QUIT và giải phóng tài nguyên. */
void pop3_close(Pop3Client *client);

#endif
