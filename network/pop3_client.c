#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET Pop3Socket;
#define POP3_BAD_SOCKET INVALID_SOCKET
#else
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int Pop3Socket;
#define POP3_BAD_SOCKET (-1)
#define closesocket close
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#endif

#include "pop3_client.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef SMTP_WITH_TLS
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

enum {
    POP3_TIMEOUT_SECONDS = 15,
    POP3_MAX_EMAIL_BYTES = 128 * 1024 * 1024 /* 128 MB */
};

struct Pop3Client {
    Pop3Socket fd;
    int connected;
    char buffer[8192];
    size_t pos;
    size_t end;
#ifdef SMTP_WITH_TLS
    SSL_CTX *ctx;
    SSL *tls;
#endif
};

static void sanitize_reply(const char *src, char *dst, size_t cap)
{
    size_t n = 0;
    for (; *src && n + 1 < cap; ++src) {
        unsigned char c = (unsigned char)*src;
        dst[n++] = (c < 32 || c == 127) ? ' ' : (char)c;
    }
    dst[n] = '\0';
}

static int connect_timed(Pop3Socket fd, const struct addrinfo *addr)
{
#ifdef _WIN32
    u_long mode = 1;
    if (ioctlsocket(fd, FIONBIO, &mode))
        return -1;
    DWORD timeout = POP3_TIMEOUT_SECONDS * 1000;
    int len = sizeof(int);
    int nfds = 0;
#else
    int flags = fcntl(fd, F_GETFL);
    if (fd >= FD_SETSIZE || flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK))
        return -1;
    struct timeval timeout = {POP3_TIMEOUT_SECONDS, 0};
    socklen_t len = sizeof(int);
    int nfds = fd + 1;
#endif
    if (connect(fd, addr->ai_addr, (int)addr->ai_addrlen) != 0) {
#ifdef _WIN32
        if (WSAGetLastError() != WSAEWOULDBLOCK)
            return -1;
#else
        if (errno != EINPROGRESS)
            return -1;
#endif
        fd_set writable, failed;
        FD_ZERO(&writable);
        FD_ZERO(&failed);
        FD_SET(fd, &writable);
        FD_SET(fd, &failed);
        struct timeval wait = {POP3_TIMEOUT_SECONDS, 0};
        int status = 0;
        if (select(nfds, NULL, &writable, &failed, &wait) <= 0 ||
            getsockopt(fd, SOL_SOCKET, SO_ERROR, (char *)&status, &len) || status)
            return -1;
    }
#ifdef _WIN32
    mode = 0;
    if (ioctlsocket(fd, FIONBIO, &mode))
        return -1;
#else
    if (fcntl(fd, F_SETFL, flags))
        return -1;
#endif
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&timeout, sizeof timeout) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&timeout, sizeof timeout))
        return -1;
    return 0;
}

static int pop3_upgrade_tls(Pop3Client *c, const char *host, MailError *error)
{
#ifdef SMTP_WITH_TLS
    if (c->pos != c->end)
        return mail_fail(error, "Phản hồi trước khi bật TLS chứa dữ liệu thừa.");
    c->ctx = SSL_CTX_new(TLS_client_method());
    if (!c->ctx || !SSL_CTX_set_min_proto_version(c->ctx, TLS1_2_VERSION) ||
        !SSL_CTX_set_default_verify_paths(c->ctx))
        return mail_fail(error, "Không khởi tạo được TLS hoặc kho chứng chỉ CA.");
    SSL_CTX_set_verify(c->ctx, SSL_VERIFY_PEER, NULL);
    c->tls = SSL_new(c->ctx);
    if (!c->tls || SSL_set_fd(c->tls, (int)c->fd) != 1)
        return mail_fail(error, "Không gắn được TLS vào socket POP3.");
    unsigned char addr[16];
    if (inet_pton(AF_INET, host, addr) == 1 || inet_pton(AF_INET6, host, addr) == 1) {
        if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(c->tls), host))
            return mail_fail(error, "Không cấu hình được xác minh IP cho TLS.");
    } else if (SSL_set_tlsext_host_name(c->tls, host) != 1 ||
               SSL_set1_host(c->tls, host) != 1) {
        return mail_fail(error, "Không cấu hình được xác minh tên máy chủ cho TLS.");
    }
    if (SSL_connect(c->tls) != 1 || SSL_get_verify_result(c->tls) != X509_V_OK)
        return mail_fail(error, "Bắt tay TLS với POP3 Server thất bại.");
    return 0;
#else
    (void)c;
    (void)host;
    return mail_fail(error, "Cần biên dịch với TLS=1 để dùng POP3S/STLS.");
#endif
}

static int pop3_send_all(Pop3Client *c, const char *data, size_t len, MailError *error)
{
    while (len) {
        int chunk = len > 16384 ? 16384 : (int)len;
        int n;
#ifdef SMTP_WITH_TLS
        if (c->tls)
            n = SSL_write(c->tls, data, chunk);
        else
#endif
        {
#ifdef _WIN32
            n = send(c->fd, data, chunk, 0);
            if (n < 0 && WSAGetLastError() == WSAEINTR)
                continue;
#else
            n = (int)send(c->fd, data, (size_t)chunk, MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR)
                continue;
#endif
        }
        if (n <= 0) {
            c->connected = 0;
            return mail_fail(error, "Kết nối POP3 bị ngắt hoặc hết thời gian gửi.");
        }
        data += n;
        len -= (size_t)n;
    }
    return 0;
}

static int pop3_refill(Pop3Client *c, MailError *error)
{
    int n;
#ifdef SMTP_WITH_TLS
    if (c->tls)
        n = SSL_read(c->tls, c->buffer, sizeof c->buffer);
    else
#endif
    {
#ifdef _WIN32
        do {
            n = recv(c->fd, c->buffer, sizeof c->buffer, 0);
        } while (n < 0 && WSAGetLastError() == WSAEINTR);
#else
        do {
            n = (int)recv(c->fd, c->buffer, sizeof c->buffer, 0);
        } while (n < 0 && errno == EINTR);
#endif
    }
    if (n <= 0) {
        c->connected = 0;
        return mail_fail(error, n == 0 ? "POP3 Server đã đóng kết nối."
                                       : "Lỗi đọc hoặc hết thời gian chờ POP3 Server.");
    }
    c->pos = 0;
    c->end = (size_t)n;
    return 0;
}

/* Đọc một dòng kết thúc bằng CRLF (hoặc LF), bỏ ký tự xuống dòng. */
static int pop3_readline(Pop3Client *c, char *line, size_t capacity,
                         size_t *out_len, MailError *error)
{
    size_t n = 0;
    for (;;) {
        if (c->pos == c->end && pop3_refill(c, error))
            return -1;
        char ch = c->buffer[c->pos++];
        if (ch == '\n') {
            if (n && line[n - 1] == '\r')
                --n;
            line[n] = '\0';
            if (out_len)
                *out_len = n;
            return 0;
        }
        if (n + 1 >= capacity)
            return mail_fail(error, "Dòng phản hồi POP3 vượt quá kích thước cho phép.");
        line[n++] = ch;
    }
}

static int pop3_send_cmd(Pop3Client *c, int is_secret, MailError *error,
                         const char *format, ...)
{
    if (!c || !c->connected)
        return mail_fail(error, "Chưa có kết nối tới POP3 Server.");
    char cmd[1024];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(cmd, sizeof cmd - 2, format, args);
    va_end(args);
    if (n < 0 || (size_t)n >= sizeof cmd - 2) {
        if (is_secret)
            mail_clear_secret(cmd, sizeof cmd);
        return mail_fail(error, "Lệnh POP3 quá dài.");
    }
    cmd[n++] = '\r';
    cmd[n++] = '\n';
    int status = pop3_send_all(c, cmd, (size_t)n, error);
    if (is_secret)
        mail_clear_secret(cmd, sizeof cmd);
    return status;
}

static int pop3_expect_ok(Pop3Client *c, char *reply, size_t cap,
                          const char *step, MailError *error)
{
    char local[1024];
    char *buf = reply ? reply : local;
    size_t buf_cap = reply ? cap : sizeof local;
    if (pop3_readline(c, buf, buf_cap, NULL, error))
        return -1;
    if (strncmp(buf, "+OK", 3) == 0 && (buf[3] == '\0' || buf[3] == ' ' || buf[3] == '\t'))
        return 0;
    char clean[320];
    sanitize_reply(buf, clean, sizeof clean);
    return mail_fail(error, "%s thất bại. Server trả về: %s", step, clean);
}

/* Đọc phản hồi nhiều dòng của POP3 (kết thúc bằng dòng chỉ có ".").
 * Tự động bỏ dot-stuffing (dòng bắt đầu bằng ".." -> "."). */
static int pop3_read_multiline(Pop3Client *c, char **out_data, size_t *out_len,
                               MailError *error)
{
    size_t cap = 4096;
    size_t used = 0;
    char *data = malloc(cap);
    if (!data)
        return mail_fail(error, "Không đủ bộ nhớ để nhận dữ liệu email.");

    char line[16384];
    for (;;) {
        size_t len = 0;
        if (pop3_readline(c, line, sizeof line, &len, error)) {
            free(data);
            return -1;
        }
        if (len == 1 && line[0] == '.')
            break;

        const char *src = line;
        if (len >= 2 && line[0] == '.' && line[1] == '.') {
            src = line + 1;
            --len;
        }

        if (len > POP3_MAX_EMAIL_BYTES || used > (size_t)POP3_MAX_EMAIL_BYTES - len - 3) {
            free(data);
            return mail_fail(error, "Email vượt quá giới hạn dung lượng cho phép.");
        }
        size_t needed = used + len + 3;
        if (needed > cap) {
            size_t new_cap = cap;
            while (new_cap < needed) {
                if (new_cap > (size_t)POP3_MAX_EMAIL_BYTES / 2) {
                    new_cap = needed;
                    break;
                }
                new_cap *= 2;
            }
            char *grown = realloc(data, new_cap);
            if (!grown) {
                free(data);
                return mail_fail(error, "Không đủ bộ nhớ khi nhận nội dung email.");
            }
            data = grown;
            cap = new_cap;
        }
        memcpy(data + used, src, len);
        used += len;
        data[used++] = '\r';
        data[used++] = '\n';
    }
    data[used] = '\0';
    *out_data = data;
    if (out_len)
        *out_len = used;
    return 0;
}

Pop3Client *pop3_connect(const Pop3Config *config, MailError *error)
{
    MailError fallback;
    if (!error)
        error = &fallback;
    error->text[0] = '\0';

    if (!config || !config->host || !*config->host || !config->port) {
        mail_fail(error, "Thiếu địa chỉ hoặc cổng POP3 Server.");
        return NULL;
    }
#ifndef SMTP_WITH_TLS
    if (config->use_tls || config->stls) {
        mail_fail(error, "Cần biên dịch với TLS=1 để dùng POP3S/STLS.");
        return NULL;
    }
#endif

    Pop3Client *c = calloc(1, sizeof *c);
    if (!c) {
        mail_fail(error, "Không đủ bộ nhớ cho kết nối POP3.");
        return NULL;
    }
    c->fd = POP3_BAD_SOCKET;

#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) {
        mail_fail(error, "Không khởi tạo được Winsock.");
        free(c);
        return NULL;
    }
#endif

    char service[8];
    snprintf(service, sizeof service, "%u", (unsigned)config->port);
    struct addrinfo hints = {0}, *addresses = NULL;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(config->host, service, &hints, &addresses) != 0) {
        mail_fail(error, "Không phân giải được địa chỉ POP3 Server: %s.", config->host);
        pop3_close(c);
        return NULL;
    }

    for (const struct addrinfo *a = addresses; a; a = a->ai_next) {
        Pop3Socket fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd == POP3_BAD_SOCKET)
            continue;
        if (!connect_timed(fd, a)) {
            c->fd = fd;
            break;
        }
        closesocket(fd);
    }
    freeaddrinfo(addresses);

    if (c->fd == POP3_BAD_SOCKET) {
        mail_fail(error, "Không kết nối được tới POP3 Server %s:%u.",
                  config->host, (unsigned)config->port);
        pop3_close(c);
        return NULL;
    }
    c->connected = 1;

    if (config->use_tls) {
        if (pop3_upgrade_tls(c, config->host, error)) {
            pop3_close(c);
            return NULL;
        }
    }

    if (pop3_expect_ok(c, NULL, 0, "Lời chào POP3", error)) {
        pop3_close(c);
        return NULL;
    }

    if (config->stls && !config->use_tls) {
        if (pop3_send_cmd(c, 0, error, "STLS") ||
            pop3_expect_ok(c, NULL, 0, "STLS", error) ||
            pop3_upgrade_tls(c, config->host, error)) {
            pop3_close(c);
            return NULL;
        }
    }

    return c;
}

int pop3_login(Pop3Client *client, const char *username, const char *password,
               MailError *error)
{
    MailError fallback;
    if (!error)
        error = &fallback;
    error->text[0] = '\0';

    if (!client || !client->connected)
        return mail_fail(error, "Chưa kết nối tới POP3 Server.");
    if (!username || !*username || !password || !*password)
        return mail_fail(error, "Tên đăng nhập và mật khẩu không được để trống.");
    for (const char *p = username; *p; ++p)
        if (*p == '\r' || *p == '\n')
            return mail_fail(error, "Tên đăng nhập chứa ký tự không hợp lệ.");
    for (const char *p = password; *p; ++p)
        if (*p == '\r' || *p == '\n')
            return mail_fail(error, "Mật khẩu chứa ký tự không hợp lệ.");

    if (pop3_send_cmd(client, 0, error, "USER %s", username) ||
        pop3_expect_ok(client, NULL, 0, "Đăng nhập (USER)", error))
        return -1;
    if (pop3_send_cmd(client, 1, error, "PASS %s", password) ||
        pop3_expect_ok(client, NULL, 0, "Đăng nhập (PASS)", error))
        return -1;
    return 0;
}

int pop3_stat(Pop3Client *client, size_t *count, uint64_t *total_bytes,
              MailError *error)
{
    MailError fallback;
    if (!error)
        error = &fallback;
    error->text[0] = '\0';

    char reply[1024];
    if (pop3_send_cmd(client, 0, error, "STAT") ||
        pop3_expect_ok(client, reply, sizeof reply, "STAT", error))
        return -1;

    const char *p = reply + 3;
    while (*p == ' ' || *p == '\t')
        ++p;
    char *end1 = NULL;
    unsigned long long cnt = strtoull(p, &end1, 10);
    if (end1 == p || (*end1 != ' ' && *end1 != '\t'))
        return mail_fail(error, "Phản hồi STAT không đúng định dạng.");
    p = end1;
    while (*p == ' ' || *p == '\t')
        ++p;
    char *end2 = NULL;
    unsigned long long bytes = strtoull(p, &end2, 10);
    if (end2 == p)
        return mail_fail(error, "Phản hồi STAT thiếu tổng dung lượng.");

    if (count)
        *count = (size_t)cnt;
    if (total_bytes)
        *total_bytes = (uint64_t)bytes;
    return 0;
}

int pop3_list(Pop3Client *client, Pop3MailInfo **items, size_t *count,
              MailError *error)
{
    MailError fallback;
    if (!error)
        error = &fallback;
    error->text[0] = '\0';

    if (!items || !count)
        return mail_fail(error, "Tham số đầu ra cho LIST không hợp lệ.");
    *items = NULL;
    *count = 0;

    if (pop3_send_cmd(client, 0, error, "LIST") ||
        pop3_expect_ok(client, NULL, 0, "LIST", error))
        return -1;

    size_t cap = 16;
    size_t n = 0;
    Pop3MailInfo *arr = malloc(cap * sizeof *arr);
    if (!arr)
        return mail_fail(error, "Không đủ bộ nhớ cho danh sách email.");

    char line[1024];
    for (;;) {
        size_t len = 0;
        if (pop3_readline(client, line, sizeof line, &len, error)) {
            free(arr);
            return -1;
        }
        if (len == 1 && line[0] == '.')
            break;

        const char *p = line;
        while (*p == ' ' || *p == '\t')
            ++p;
        char *end1 = NULL;
        unsigned long idx = strtoul(p, &end1, 10);
        if (end1 == p || idx == 0)
            continue;
        p = end1;
        while (*p == ' ' || *p == '\t')
            ++p;
        char *end2 = NULL;
        unsigned long long sz = strtoull(p, &end2, 10);
        if (end2 == p)
            continue;

        if (n == cap) {
            size_t new_cap = cap * 2;
            Pop3MailInfo *grown = realloc(arr, new_cap * sizeof *arr);
            if (!grown) {
                free(arr);
                return mail_fail(error, "Không đủ bộ nhớ cho danh sách email.");
            }
            arr = grown;
            cap = new_cap;
        }
        arr[n].index = (unsigned int)idx;
        arr[n].size = (uint64_t)sz;
        ++n;
    }

    if (n == 0) {
        free(arr);
        arr = NULL;
    }
    *items = arr;
    *count = n;
    return 0;
}

int pop3_top(Pop3Client *client, unsigned int index, unsigned int lines,
             char **out_data, size_t *out_len, MailError *error)
{
    MailError fallback;
    if (!error)
        error = &fallback;
    error->text[0] = '\0';

    if (!out_data || index == 0)
        return mail_fail(error, "Số thứ tự email không hợp lệ.");
    *out_data = NULL;
    if (out_len)
        *out_len = 0;

    if (pop3_send_cmd(client, 0, error, "TOP %u %u", index, lines) ||
        pop3_expect_ok(client, NULL, 0, "TOP", error))
        return -1;
    return pop3_read_multiline(client, out_data, out_len, error);
}

int pop3_retr(Pop3Client *client, unsigned int index,
              char **out_data, size_t *out_len, MailError *error)
{
    MailError fallback;
    if (!error)
        error = &fallback;
    error->text[0] = '\0';

    if (!out_data || index == 0)
        return mail_fail(error, "Số thứ tự email không hợp lệ.");
    *out_data = NULL;
    if (out_len)
        *out_len = 0;

    if (pop3_send_cmd(client, 0, error, "RETR %u", index) ||
        pop3_expect_ok(client, NULL, 0, "RETR", error))
        return -1;
    return pop3_read_multiline(client, out_data, out_len, error);
}

int pop3_is_connected(const Pop3Client *client)
{
    return client && client->connected;
}

int pop3_quit(Pop3Client *client, MailError *error)
{
    MailError fallback;
    if (!error)
        error = &fallback;
    error->text[0] = '\0';

    if (!client)
        return 0;
    int status = 0;
    if (client->connected) {
        if (pop3_send_cmd(client, 0, error, "QUIT") ||
            pop3_expect_ok(client, NULL, 0, "QUIT", error))
            status = -1;
    }
    pop3_close(client);
    return status;
}

void pop3_close(Pop3Client *client)
{
    if (!client)
        return;
#ifdef SMTP_WITH_TLS
    SSL_free(client->tls);
    SSL_CTX_free(client->ctx);
#endif
    if (client->fd != POP3_BAD_SOCKET)
        closesocket(client->fd);
#ifdef _WIN32
    WSACleanup();
#endif
    free(client);
}
