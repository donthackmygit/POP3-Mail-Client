#include "ui/compose.h"

#include <signal.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>

static UINT input_cp, output_cp;

static void restore_console(void)
{
    if (input_cp)
        SetConsoleCP(input_cp);
    if (output_cp)
        SetConsoleOutputCP(output_cp);
}
#endif

static void usage(const char *program)
{
    printf("Cách dùng: %s [--host HOST] [--port PORT] [--domain DOMAIN] "
           "[--auth] [--starttls]\n"
           "  --host       Địa chỉ máy chủ SMTP (mặc định 127.0.0.1)\n"
           "  --port       Cổng SMTP (mặc định 25)\n"
           "  --domain     Miền cho tên tài khoản viết tắt (mặc định localhost)\n"
           "  --auth       Đăng nhập SMTP bằng phần tên đứng trước @\n"
           "  --starttls   Yêu cầu nâng cấp kết nối SMTP lên TLS\n", program);
}

int main(int argc, char **argv)
{
#ifdef _WIN32
    input_cp = GetConsoleCP();
    output_cp = GetConsoleOutputCP();
    atexit(restore_console);
    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);
#else
    signal(SIGPIPE, SIG_IGN);
#endif
    SmtpConfig config = {.host = "127.0.0.1", .port = 25};
    const char *domain = "localhost";
    int auth = 0;
    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--host") && i + 1 < argc) {
            config.host = argv[++i];
        } else if (!strcmp(argv[i], "--domain") && i + 1 < argc) {
            domain = argv[++i];
        } else if (!strcmp(argv[i], "--port") && i + 1 < argc) {
            char *end;
            long port = strtol(argv[++i], &end, 10);
            if (*end || port < 1 || port > 65535) {
                fputs("Cổng phải nằm trong khoảng 1 đến 65535.\n", stderr);
                return EXIT_FAILURE;
            }
            config.port = (unsigned short)port;
        } else if (!strcmp(argv[i], "--auth")) {
            auth = 1;
        } else if (!strcmp(argv[i], "--starttls")) {
            config.starttls = 1;
        } else {
            usage(argv[0]);
            return !strcmp(argv[i], "--help") ? EXIT_SUCCESS : EXIT_FAILURE;
        }
    }
    char check[256];
    if (!*config.host || snprintf(check, sizeof check, "a@%s", domain) >= (int)sizeof check ||
        !mail_address_valid(check)) {
        fputs("Tên máy chủ hoặc miền thư không hợp lệ.\n", stderr);
        return EXIT_FAILURE;
    }
#ifndef SMTP_WITH_TLS
    if (config.starttls) {
        fputs("Cần biên dịch với make TLS=1 để dùng STARTTLS.\n", stderr);
        return EXIT_FAILURE;
    }
#endif
    printf("\n=== GỬI THƯ NỘI BỘ ===\nSMTP %s:%u  |  Miền %s\n",
           config.host, (unsigned)config.port, domain);
    char from[256], user[65], choice[16];
    while (!prompt_address("Người gửi (user1, user2 hoặc email đầy đủ): ", domain, from)) {
        if (auth) {
            size_t len = (size_t)(strchr(from, '@') - from);
            memcpy(user, from, len);
            user[len] = '\0';
            config.username = user;
        }
        for (;;) {
            printf("\n=== %s ===\n", from);
            puts("1. Gửi email\n2. Gửi email kèm tệp\n3. Đổi người gửi\n0. Thoát");
            if (prompt_line("Lựa chọn: ", choice, sizeof choice) || !strcmp(choice, "0"))
                return EXIT_SUCCESS;
            if (!strcmp(choice, "3"))
                break;
            if (!strcmp(choice, "1") || !strcmp(choice, "2"))
                compose_mail(&config, from, choice[0] == '2');
            else
                puts("Vui lòng chọn 0, 1, 2 hoặc 3.");
        }
    }
    return EXIT_SUCCESS;
}
