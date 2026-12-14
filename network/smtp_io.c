#ifdef _WIN32
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0600
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET Socket;
#define BAD_SOCKET INVALID_SOCKET
#else
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int Socket;
#define BAD_SOCKET (-1)
#define closesocket close
#ifndef MSG_NOSIGNAL
#define MSG_NOSIGNAL 0
#endif
#endif

#include "smtp_io.h"
#include <stdlib.h>

#ifdef SMTP_WITH_TLS
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#endif

enum { TIMEOUT_SECONDS = 15 };

struct SmtpIO {
    Socket fd;
    MailError *error;
    int loopback;
    char buffer[4096];
    size_t pos, end;
#ifdef SMTP_WITH_TLS
    SSL_CTX *ctx;
    SSL *tls;
#endif
};

static int is_loopback(const struct sockaddr *addr)
{
    if (addr->sa_family == AF_INET) {
        const struct sockaddr_in *v4 = (const struct sockaddr_in *)addr;
        return (ntohl(v4->sin_addr.s_addr) >> 24) == 127;
    }
    if (addr->sa_family == AF_INET6) {
        const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)addr;
        return IN6_IS_ADDR_LOOPBACK(&v6->sin6_addr);
    }
    return 0;
}

/* Chỉ chuyển sang non-blocking lúc connect. Đọc và ghi dùng timeout socket. */
static int connect_timed(Socket fd, const struct addrinfo *addr)
{
#ifdef _WIN32
    u_long mode = 1;
    if (ioctlsocket(fd, FIONBIO, &mode))
        return -1;
    DWORD timeout = TIMEOUT_SECONDS * 1000;
    int len = sizeof(int);
    int nfds = 0;
#else
    int flags = fcntl(fd, F_GETFL);
    if (fd >= FD_SETSIZE || flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK))
        return -1;
    struct timeval timeout = {TIMEOUT_SECONDS, 0};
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
        struct timeval wait = {TIMEOUT_SECONDS, 0};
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

SmtpIO *smtp_io_open(const char *host, unsigned short port, MailError *error)
{
    SmtpIO *io = calloc(1, sizeof *io);
    if (!io) {
        mail_fail(error, "Không đủ bộ nhớ cho kết nối SMTP.");
        return NULL;
    }
    io->error = error;
    io->fd = BAD_SOCKET;
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa)) {
        mail_fail(error, "Không khởi tạo được Winsock.");
        free(io);
        return NULL;
    }
#endif
    char service[6];
    snprintf(service, sizeof service, "%u", (unsigned)port);
    struct addrinfo hints = {0}, *addresses;
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, service, &hints, &addresses) != 0) {
        mail_fail(error, "Không phân giải được máy chủ %s.", host);
        smtp_io_close(io);
        return NULL;
    }
    for (const struct addrinfo *a = addresses; a; a = a->ai_next) {
        Socket fd = socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd == BAD_SOCKET)
            continue;
        if (!connect_timed(fd, a)) {
            io->fd = fd;
            io->loopback = is_loopback(a->ai_addr);
            break;
        }
        closesocket(fd);
    }
    freeaddrinfo(addresses);
    if (io->fd == BAD_SOCKET) {
        mail_fail(error, "Không kết nối được SMTP tại %s:%u. Kiểm tra máy chủ và cổng.",
                  host, (unsigned)port);
        smtp_io_close(io);
        return NULL;
    }
    return io;
}

int smtp_io_starttls(SmtpIO *io, const char *host)
{
#ifdef SMTP_WITH_TLS
    if (io->pos != io->end)
        return mail_fail(io->error, "Phản hồi STARTTLS chứa dữ liệu thừa.");
    io->ctx = SSL_CTX_new(TLS_client_method());
    if (!io->ctx || !SSL_CTX_set_min_proto_version(io->ctx, TLS1_2_VERSION) ||
        !SSL_CTX_set_default_verify_paths(io->ctx))
        return mail_fail(io->error, "Không khởi tạo được TLS hoặc kho chứng chỉ CA.");
    SSL_CTX_set_verify(io->ctx, SSL_VERIFY_PEER, NULL);
    io->tls = SSL_new(io->ctx);
    if (!io->tls || SSL_set_fd(io->tls, (int)io->fd) != 1)
        return mail_fail(io->error, "Không gắn được TLS vào socket.");
    unsigned char address[16];
    if (inet_pton(AF_INET, host, address) == 1 || inet_pton(AF_INET6, host, address) == 1) {
        if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(io->tls), host))
            return mail_fail(io->error, "Không cấu hình được xác minh IP.");
    } else if (SSL_set_tlsext_host_name(io->tls, host) != 1 ||
               SSL_set1_host(io->tls, host) != 1) {
        return mail_fail(io->error, "Không cấu hình được xác minh tên máy chủ.");
    }
    if (SSL_connect(io->tls) != 1 || SSL_get_verify_result(io->tls) != X509_V_OK)
        return mail_fail(io->error, "Bắt tay TLS thất bại. Kiểm tra tên máy chủ và CA.");
    return 0;
#else
    (void)host;
    return mail_fail(io->error, "Cần biên dịch với make TLS=1 để dùng STARTTLS.");
#endif
}

int smtp_io_auth_allowed(const SmtpIO *io)
{
#ifdef SMTP_WITH_TLS
    if (io->tls && SSL_is_init_finished(io->tls))
        return 1;
#endif
    return io->loopback;
}

int smtp_io_send(SmtpIO *io, const char *data, size_t len)
{
    while (len) {
        int chunk = len > 16384 ? 16384 : (int)len;
        int n;
#ifdef SMTP_WITH_TLS
        if (io->tls)
            n = SSL_write(io->tls, data, chunk);
        else
#endif
        {
#ifdef _WIN32
            n = send(io->fd, data, chunk, 0);
            if (n < 0 && WSAGetLastError() == WSAEINTR)
                continue;
#else
            n = (int)send(io->fd, data, (size_t)chunk, MSG_NOSIGNAL);
            if (n < 0 && errno == EINTR)
                continue;
#endif
        }
        if (n <= 0)
            return mail_fail(io->error, "Kết nối SMTP bị ngắt hoặc hết thời gian gửi.");
        data += n;
        len -= (size_t)n;
    }
    return 0;
}

static int refill(SmtpIO *io)
{
    int n;
#ifdef SMTP_WITH_TLS
    if (io->tls)
        n = SSL_read(io->tls, io->buffer, sizeof io->buffer);
    else
#endif
    {
#ifdef _WIN32
        do {
            n = recv(io->fd, io->buffer, sizeof io->buffer, 0);
        } while (n < 0 && WSAGetLastError() == WSAEINTR);
#else
        do {
            n = (int)recv(io->fd, io->buffer, sizeof io->buffer, 0);
        } while (n < 0 && errno == EINTR);
#endif
    }
    if (n <= 0)
        return mail_fail(io->error, n == 0 ? "Máy chủ SMTP đã đóng kết nối."
                                           : "Lỗi đọc hoặc hết thời gian chờ SMTP.");
    io->pos = 0;
    io->end = (size_t)n;
    return 0;
}

/* TCP có thể tách một dòng thành nhiều gói hoặc gộp nhiều dòng trong một gói. */
int smtp_io_readline(SmtpIO *io, char *line, size_t capacity)
{
    size_t n = 0;
    for (;;) {
        if (io->pos == io->end && refill(io))
            return -1;
        char c = io->buffer[io->pos++];
        if (c == '\n' && n && line[n - 1] == '\r') {
            line[n - 1] = '\0';
            return 0;
        }
        if (c == '\0' || c == '\n' || n >= capacity || (n && line[n - 1] == '\r'))
            return mail_fail(io->error, "Phản hồi SMTP quá dài hoặc sai định dạng.");
        line[n++] = c;
    }
}

void smtp_io_close(SmtpIO *io)
{
    if (!io)
        return;
#ifdef SMTP_WITH_TLS
    SSL_free(io->tls);
    SSL_CTX_free(io->ctx);
#endif
    if (io->fd != BAD_SOCKET)
        closesocket(io->fd);
#ifdef _WIN32
    WSACleanup();
#endif
    free(io);
}
