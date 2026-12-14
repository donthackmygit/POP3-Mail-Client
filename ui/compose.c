#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "compose.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

int prompt_line(const char *prompt, char *out, size_t capacity)
{
    for (;;) {
        fputs(prompt, stdout);
        fflush(stdout);
        if (!fgets(out, (int)capacity, stdin))
            return -1;
        size_t n = strlen(out);
        if (n && out[n - 1] == '\n') {
            out[--n] = '\0';
        } else {
            int c = getchar();
            if (c != '\n' && c != EOF) {
                while ((c = getchar()) != '\n' && c != EOF) {}
                fprintf(stderr, "Dòng quá dài. Nhập lại tối đa %zu byte.\n", capacity - 1);
                continue;
            }
        }
        if (n && out[n - 1] == '\r')
            out[n - 1] = '\0';
        return 0;
    }
}

int prompt_address(const char *prompt, const char *domain, char address[256])
{
    char input[256];
    for (;;) {
        if (prompt_line(prompt, input, sizeof input))
            return -1;
        int n = strchr(input, '@')
              ? snprintf(address, 256, "%s", input)
              : snprintf(address, 256, "%s@%s", input, domain);
        if (n > 0 && n < 256 && mail_address_valid(address))
            return 0;
        puts("Địa chỉ không hợp lệ. Nhập tên tài khoản hoặc địa chỉ đầy đủ.");
    }
}

static int password_prompt(char password[256])
{
#ifdef _WIN32
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode;
    if (!GetConsoleMode(in, &mode) || !SetConsoleMode(in, mode & ~ENABLE_ECHO_INPUT))
        return -1;
#else
    struct termios old, hidden;
    if (tcgetattr(STDIN_FILENO, &old))
        return -1;
    hidden = old;
    hidden.c_lflag &= ~ECHO;
    if (tcsetattr(STDIN_FILENO, TCSANOW, &hidden))
        return -1;
#endif
    int result = prompt_line("Mật khẩu SMTP (ẩn khi nhập): ", password, 256);
#ifdef _WIN32
    if (!SetConsoleMode(in, mode))
        result = -1;
#else
    if (tcsetattr(STDIN_FILENO, TCSANOW, &old))
        result = -1;
#endif
    putchar('\n');
    return result;
}

static char *read_body(void)
{
    puts("Nhập nội dung. Gõ một dấu . trên dòng riêng để kết thúc.");
    puts("Muốn viết một dòng bắt đầu bằng dấu chấm, thêm một dấu chấm ở đầu.");
    size_t used = 0, capacity = 1024;
    char *body = malloc(capacity);
    if (!body)
        return NULL;
    body[0] = '\0';
    int first = 1;
    char line[8192];
    while (!prompt_line("> ", line, sizeof line)) {
        if (!strcmp(line, "."))
            return body;
        const char *text = line + (line[0] == '.' && line[1] == '.');
        size_t n = strlen(text);
        if (used > SIZE_MAX - n - 2)
            break;
        size_t needed = used + n + 2;
        if (needed > capacity) {
            capacity = needed <= SIZE_MAX / 2 ? needed * 2 : needed;
            char *larger = realloc(body, capacity);
            if (!larger)
                break;
            body = larger;
        }
        if (!first)
            body[used++] = '\n';
        memcpy(body + used, text, n + 1);
        used += n;
        first = 0;
    }
    free(body);
    return NULL;
}

static int read_paths(const char ***paths, size_t *count)
{
    puts("Mỗi dòng nhập một đường dẫn tệp. Nhấn Enter trên dòng trống để hoàn tất.");
    char line[4096];
    while (!prompt_line("Tệp: ", line, sizeof line)) {
        size_t len = strlen(line);
        if (!len) {
            if (*count)
                return 0;
            puts("Chưa chọn tệp. Đã hủy gửi.");
            return -1;
        }
        const char *name = line;
        if (len >= 2 && line[0] == '"' && line[len - 1] == '"') {
            line[len - 1] = '\0';
            name = line + 1;
        }
        if (*count >= SIZE_MAX / sizeof **paths)
            break;
        const char **next = realloc(*paths, (*count + 1) * sizeof *next);
        if (!next)
            break;
        *paths = next;
        char *copy = malloc(strlen(name) + 1);
        if (!copy)
            break;
        strcpy(copy, name);
        next[(*count)++] = copy;
    }
    fputs("Không đọc được danh sách tệp.\n", stderr);
    return -1;
}

void compose_mail(const SmtpConfig *config, const char *from, int with_files)
{
    if (!config || !mail_address_valid(from)) {
        fputs("Thiếu cấu hình SMTP hoặc địa chỉ người gửi không hợp lệ.\n", stderr);
        return;
    }
    char to[256], subject[2048], answer[16], password[256] = {0};
    const char **paths = NULL;
    size_t count = 0;
    SmtpConfig session = *config;
    if (prompt_address("Người nhận: ", strchr(from, '@') + 1, to) ||
        prompt_line("Tiêu đề: ", subject, sizeof subject))
        return;
    char *body = read_body();
    if (!body) {
        fputs("Không đọc được nội dung thư.\n", stderr);
        return;
    }
    if (with_files && read_paths(&paths, &count))
        goto cleanup;
    if (!*body && !count) {
        puts("Thư trống. Hãy nhập nội dung hoặc đính kèm tệp.");
        goto cleanup;
    }

    printf("\nTừ %s đến %s\nTiêu đề: %s\nSố tệp: %zu\n", from, to, subject, count);
    if (prompt_line("Gửi thư này? [y/N] ", answer, sizeof answer) ||
        (strcmp(answer, "y") && strcmp(answer, "Y"))) {
        puts("Đã hủy gửi.");
        goto cleanup;
    }
    if (session.username && !session.password) {
        printf("Tài khoản SMTP: %s\n", session.username);
        if (password_prompt(password)) {
            fputs("Không nhập được mật khẩu ở chế độ ẩn. Hãy dùng terminal tương tác.\n", stderr);
            goto cleanup;
        }
        session.password = password;
    }
    MailMessage message = {
        .from = from, .to = to, .subject = subject, .body = body,
        .attachments = paths, .attachment_count = count
    };
    MailError error;
    puts("Đang gửi thư...");
    SmtpStatus status = smtp_send(&session, &message, &error);
    if (status == SMTP_ACCEPTED)
        printf("Máy chủ SMTP đã nhận thư gửi đến %s.\n", to);
    else if (status == SMTP_UNCONFIRMED)
        fprintf(stderr, "%s\n", error.text);
    else
        fprintf(stderr, "Gửi thư thất bại. %s\n", error.text);

cleanup:
    mail_clear_secret(password, sizeof password);
    for (size_t i = 0; i < count; ++i)
        free((void *)paths[i]);
    free(paths);
    free(body);
}
