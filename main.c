#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "email/attachment.h"
#include "email/email_parser.h"
#include "email/message.h"
#include "network/pop3_client.h"
#include "network/smtp_client.h"
#include "ui/compose.h"
#include "utils/mail_error.h"

#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <io.h>
#include <windows.h>

static UINT saved_input_cp, saved_output_cp;

static void restore_console(void)
{
    if (saved_input_cp)
        SetConsoleCP(saved_input_cp);
    if (saved_output_cp)
        SetConsoleOutputCP(saved_output_cp);
}
#else
#include <termios.h>
#include <unistd.h>
#endif

static void usage(const char *program)
{
    printf("Cách dùng: %s [TÙY CHỌN]\n"
           "  --pop3-host HOST   Địa chỉ POP3 Server (mặc định 127.0.0.1)\n"
           "  --pop3-port PORT   Cổng POP3 (mặc định 110, hoặc 995 nếu dùng --pop3s)\n"
           "  --smtp-host HOST   Địa chỉ SMTP Server (mặc định theo --pop3-host)\n"
           "  --smtp-port PORT   Cổng SMTP (mặc định 25)\n"
           "  --domain DOMAIN    Miền cho tên tài khoản viết tắt (mặc định localhost)\n"
           "  --downloads DIR    Thư mục lưu tệp đính kèm (mặc định downloads)\n"
           "  --smtp-auth        Dùng tài khoản đang đăng nhập để xác thực SMTP\n"
           "  --starttls         Yêu cầu nâng cấp kết nối SMTP lên TLS\n"
           "  --pop3s            Dùng kết nối POP3S (TLS ngầm định)\n"
           "  --stls             Yêu cầu nâng cấp kết nối POP3 bằng STLS\n"
           "  --help             Hiển thị hướng dẫn này\n", program);
}

static int parse_port(const char *arg, unsigned short *out_port)
{
    char *end = NULL;
    long port = strtol(arg, &end, 10);
    if (!arg || !*arg || *end || port < 1 || port > 65535)
        return -1;
    *out_port = (unsigned short)port;
    return 0;
}

static int prompt_password_hidden(const char *prompt, char *out, size_t capacity)
{
#ifdef _WIN32
    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    int is_console = GetConsoleMode(in, &mode);
    if (is_console)
        SetConsoleMode(in, mode & ~ENABLE_ECHO_INPUT);
    int res = prompt_line(prompt, out, capacity);
    if (is_console) {
        SetConsoleMode(in, mode);
        putchar('\n');
    }
    return res;
#else
    struct termios old_t, hidden_t;
    int is_tty = isatty(STDIN_FILENO) && tcgetattr(STDIN_FILENO, &old_t) == 0;
    if (is_tty) {
        hidden_t = old_t;
        hidden_t.c_lflag &= ~(tcflag_t)ECHO;
        tcsetattr(STDIN_FILENO, TCSANOW, &hidden_t);
    }
    int res = prompt_line(prompt, out, capacity);
    if (is_tty) {
        tcsetattr(STDIN_FILENO, TCSANOW, &old_t);
        putchar('\n');
    }
    return res;
#endif
}

static void print_truncated(const char *text, size_t max_chars)
{
    if (!text)
        text = "";
    size_t len = strlen(text);
    if (len <= max_chars) {
        printf("%-*s", (int)max_chars, text);
        return;
    }
    /* Cắt an toàn không cắt giữa ký tự UTF-8 nhiều byte */
    size_t cut = max_chars > 3 ? max_chars - 3 : max_chars;
    while (cut > 0 && ((unsigned char)text[cut] & 0xC0) == 0x80)
        --cut;
    fwrite(text, 1, cut, stdout);
    if (max_chars > 3)
        fputs("...", stdout);
}

static void handle_inbox(Pop3Client *client)
{
    MailError err;
    size_t stat_count = 0;
    uint64_t total_bytes = 0;
    if (pop3_stat(client, &stat_count, &total_bytes, &err) != 0) {
        fprintf(stderr, "Lỗi lấy trạng thái hộp thư: %s\n", err.text);
        return;
    }

    Pop3MailInfo *items = NULL;
    size_t count = 0;
    if (pop3_list(client, &items, &count, &err) != 0) {
        fprintf(stderr, "Lỗi lấy danh sách email: %s\n", err.text);
        return;
    }

    puts("\n========== INBOX ==========");
    if (count == 0) {
        puts("Hộp thư rỗng (không có email nào).");
        free(items);
        return;
    }

    printf("%-4s %-28s %-34s %s\n", "No.", "Người gửi", "Tiêu đề", "Kích thước");
    puts("--------------------------------------------------------------------------------");

    int top_supported = 1;
    for (size_t i = 0; i < count; ++i) {
        char *raw = NULL;
        size_t raw_len = 0;
        int fetched = -1;

        if (top_supported) {
            fetched = pop3_top(client, items[i].index, 0, &raw, &raw_len, &err);
            if (fetched != 0) {
                if (!pop3_is_connected(client)) {
                    fprintf(stderr, "Mất kết nối khi đọc header email #%u: %s\n",
                            items[i].index, err.text);
                    break;
                }
                top_supported = 0;
            }
        }
        if (fetched != 0) {
            fetched = pop3_retr(client, items[i].index, &raw, &raw_len, &err);
        }

        if (fetched == 0 && raw) {
            ParsedEmail hdr;
            email_parse_headers(raw, raw_len, &hdr);
            printf("%-4u ", items[i].index);
            print_truncated(hdr.from, 28);
            putchar(' ');
            print_truncated(hdr.subject, 34);
            printf(" %" PRIu64 " B\n", items[i].size);
            email_free(&hdr);
            free(raw);
        } else {
            printf("%-4u %-28s %-34s %" PRIu64 " B\n",
                   items[i].index, "(Lỗi đọc)", "(Không lấy được header)", items[i].size);
            if (!pop3_is_connected(client))
                break;
        }
    }

    puts("--------------------------------------------------------------------------------");
    printf("Tổng số email: %zu | Tổng dung lượng: %" PRIu64 " bytes\n",
           count, total_bytes);
    free(items);
}

static void save_single_attachment(const EmailAttachment *att, const char *download_dir)
{
    char saved_path[1024];
    size_t written = 0;
    MailError err;

    AttachmentSaveStatus st = attachment_save(att, download_dir, 0,
                                              saved_path, sizeof saved_path,
                                              &written, &err);
    if (st == ATTACH_EXISTS) {
        printf("Tệp '%s' đã tồn tại.\n", saved_path);
        char opt[16];
        if (prompt_line("Chọn: [1] Tự động đổi tên mới / [2] Ghi đè / [0] Hủy: ",
                        opt, sizeof opt) != 0)
            return;
        if (strcmp(opt, "1") == 0) {
            st = attachment_save(att, download_dir, 2,
                                 saved_path, sizeof saved_path, &written, &err);
        } else if (strcmp(opt, "2") == 0) {
            st = attachment_save(att, download_dir, 1,
                                 saved_path, sizeof saved_path, &written, &err);
        } else {
            puts("Đã hủy lưu tệp.");
            return;
        }
    }

    if (st == ATTACH_OK) {
        printf("Tải thành công! Đã lưu tại: %s (%zu bytes)\n", saved_path, written);
    } else {
        fprintf(stderr, "Lỗi lưu tệp '%s': %s\n", att->filename, err.text);
    }
}

static void prompt_download_from_parsed(const ParsedEmail *email, const char *download_dir)
{
    if (email->attachment_count == 0) {
        puts("Email này không có tệp đính kèm.");
        return;
    }

    puts("\n========== TẢI TỆP ĐÍNH KÈM ==========");
    printf("Email: %s\nDanh sách tệp đính kèm:\n", email->subject);
    for (size_t i = 0; i < email->attachment_count; ++i) {
        printf("  %zu. %s (%s)\n", i + 1,
               email->attachments[i].filename,
               email->attachments[i].content_type);
    }

    char input[32];
    if (prompt_line("Chọn số tệp để tải (nhập 'a' để tải tất cả, '0' để quay lại): ",
                    input, sizeof input) != 0)
        return;
    if (strcmp(input, "0") == 0 || !*input)
        return;

    if (strcmp(input, "a") == 0 || strcmp(input, "A") == 0) {
        for (size_t i = 0; i < email->attachment_count; ++i)
            save_single_attachment(&email->attachments[i], download_dir);
        return;
    }

    char *end = NULL;
    unsigned long idx = strtoul(input, &end, 10);
    if (*end || idx < 1 || idx > email->attachment_count) {
        puts("Số thứ tự tệp đính kèm không hợp lệ.");
        return;
    }
    save_single_attachment(&email->attachments[idx - 1], download_dir);
}

static int prompt_email_index(unsigned int *out_index)
{
    char input[32];
    if (prompt_line("Nhập số thứ tự email: ", input, sizeof input) != 0)
        return -1;
    char *end = NULL;
    unsigned long idx = strtoul(input, &end, 10);
    if (!*input || *end || idx == 0 || idx > 1000000UL) {
        puts("Số thứ tự email không hợp lệ.");
        return -1;
    }
    *out_index = (unsigned int)idx;
    return 0;
}

static void handle_read_email(Pop3Client *client, const char *download_dir)
{
    unsigned int idx = 0;
    if (prompt_email_index(&idx) != 0)
        return;

    char *raw = NULL;
    size_t raw_len = 0;
    MailError err;
    if (pop3_retr(client, idx, &raw, &raw_len, &err) != 0) {
        fprintf(stderr, "Không tải được email #%u: %s\n", idx, err.text);
        return;
    }

    ParsedEmail email;
    if (email_parse(raw, raw_len, &email, &err) != 0) {
        fprintf(stderr, "Lỗi phân tích nội dung email: %s\n", err.text);
        free(raw);
        return;
    }

    printf("\n========== CHI TIẾT EMAIL #%u ==========\n", idx);
    printf("From:    %s\n", email.from);
    printf("To:      %s\n", email.to);
    printf("Subject: %s\n", email.subject);
    printf("Date:    %s\n", email.date);
    puts("----------------------------------------");
    if (email.is_html_only)
        puts("[Nội dung được trích xuất từ HTML]");
    puts("Nội dung:");
    if (email.body_text && *email.body_text)
        puts(email.body_text);
    else
        puts("(Không có nội dung văn bản)");

    if (email.attachment_count > 0) {
        puts("----------------------------------------");
        printf("Tệp đính kèm (%zu):\n", email.attachment_count);
        for (size_t i = 0; i < email.attachment_count; ++i) {
            printf("  %zu. %s (%s)\n", i + 1,
                   email.attachments[i].filename,
                   email.attachments[i].content_type);
        }
        char ans[16];
        if (prompt_line("\nBạn có muốn tải tệp đính kèm ngay không? [y/N]: ",
                        ans, sizeof ans) == 0 &&
            (strcmp(ans, "y") == 0 || strcmp(ans, "Y") == 0)) {
            prompt_download_from_parsed(&email, download_dir);
        }
    }

    email_free(&email);
    free(raw);
}

static void handle_download_attachment(Pop3Client *client, const char *download_dir)
{
    unsigned int idx = 0;
    if (prompt_email_index(&idx) != 0)
        return;

    char *raw = NULL;
    size_t raw_len = 0;
    MailError err;
    if (pop3_retr(client, idx, &raw, &raw_len, &err) != 0) {
        fprintf(stderr, "Không tải được email #%u: %s\n", idx, err.text);
        return;
    }

    ParsedEmail email;
    if (email_parse(raw, raw_len, &email, &err) != 0) {
        fprintf(stderr, "Lỗi phân tích nội dung email: %s\n", err.text);
        free(raw);
        return;
    }

    prompt_download_from_parsed(&email, download_dir);
    email_free(&email);
    free(raw);
}

int main(int argc, char **argv)
{
#ifdef _WIN32
    saved_input_cp = GetConsoleCP();
    saved_output_cp = GetConsoleOutputCP();
    atexit(restore_console);
    SetConsoleCP(CP_UTF8);
    SetConsoleOutputCP(CP_UTF8);
#else
    signal(SIGPIPE, SIG_IGN);
#endif

    Pop3Config pop3_cfg = {.host = "127.0.0.1", .port = 110};
    SmtpConfig smtp_cfg = {.host = NULL, .port = 25};
    const char *domain = "localhost";
    const char *download_dir = "downloads";
    int smtp_auth = 0;
    int pop3_port_set = 0;

    for (int i = 1; i < argc; ++i) {
        if (!strcmp(argv[i], "--pop3-host") && i + 1 < argc) {
            pop3_cfg.host = argv[++i];
        } else if (!strcmp(argv[i], "--pop3-port") && i + 1 < argc) {
            if (parse_port(argv[++i], &pop3_cfg.port) != 0) {
                fputs("Cổng POP3 phải nằm trong khoảng 1 đến 65535.\n", stderr);
                return EXIT_FAILURE;
            }
            pop3_port_set = 1;
        } else if (!strcmp(argv[i], "--smtp-host") && i + 1 < argc) {
            smtp_cfg.host = argv[++i];
        } else if (!strcmp(argv[i], "--smtp-port") && i + 1 < argc) {
            if (parse_port(argv[++i], &smtp_cfg.port) != 0) {
                fputs("Cổng SMTP phải nằm trong khoảng 1 đến 65535.\n", stderr);
                return EXIT_FAILURE;
            }
        } else if (!strcmp(argv[i], "--domain") && i + 1 < argc) {
            domain = argv[++i];
        } else if (!strcmp(argv[i], "--downloads") && i + 1 < argc) {
            download_dir = argv[++i];
        } else if (!strcmp(argv[i], "--smtp-auth")) {
            smtp_auth = 1;
        } else if (!strcmp(argv[i], "--starttls")) {
            smtp_cfg.starttls = 1;
        } else if (!strcmp(argv[i], "--pop3s")) {
            pop3_cfg.use_tls = 1;
        } else if (!strcmp(argv[i], "--stls")) {
            pop3_cfg.stls = 1;
        } else if (!strcmp(argv[i], "--help")) {
            usage(argv[0]);
            return EXIT_SUCCESS;
        } else {
            fprintf(stderr, "Tham số không hợp lệ: %s\n", argv[i]);
            usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (pop3_cfg.use_tls && !pop3_port_set)
        pop3_cfg.port = 995;
    if (!smtp_cfg.host)
        smtp_cfg.host = pop3_cfg.host;

    char domain_check[256];
    if (!*pop3_cfg.host || !*smtp_cfg.host ||
        snprintf(domain_check, sizeof domain_check, "a@%s", domain) >= (int)sizeof domain_check ||
        !mail_address_valid(domain_check)) {
        fputs("Địa chỉ máy chủ hoặc tên miền không hợp lệ.\n", stderr);
        return EXIT_FAILURE;
    }

#ifndef SMTP_WITH_TLS
    if (smtp_cfg.starttls || pop3_cfg.use_tls || pop3_cfg.stls) {
        fputs("Cần biên dịch với TLS=1 để dùng POP3S/STLS/STARTTLS.\n", stderr);
        return EXIT_FAILURE;
    }
#endif

    for (;;) {
        printf("\n========================================\n");
        printf("           POP3 MAIL CLIENT\n");
        printf("========================================\n");
        printf("POP3: %s:%u  |  SMTP: %s:%u  |  Miền: %s\n",
               pop3_cfg.host, (unsigned)pop3_cfg.port,
               smtp_cfg.host, (unsigned)smtp_cfg.port, domain);
        puts("Đăng nhập tài khoản POP3 (nhập '0' ở ô tài khoản để thoát):");

        char username[256];
        char password[256] = {0};
        if (prompt_line("Tài khoản (ví dụ user1 hoặc user1@test.local): ",
                        username, sizeof username) != 0)
            return EXIT_SUCCESS;
        if (strcmp(username, "0") == 0)
            return EXIT_SUCCESS;
        if (!*username) {
            puts("Tài khoản không được để trống.");
            continue;
        }

        if (prompt_password_hidden("Mật khẩu (ẩn khi nhập): ",
                                   password, sizeof password) != 0) {
            mail_clear_secret(password, sizeof password);
            return EXIT_SUCCESS;
        }

        MailError err;
        puts("Đang kết nối tới POP3 Server...");
        Pop3Client *client = pop3_connect(&pop3_cfg, &err);
        if (!client) {
            fprintf(stderr, "Kết nối thất bại: %s\n", err.text);
            mail_clear_secret(password, sizeof password);
            continue;
        }

        if (pop3_login(client, username, password, &err) != 0) {
            fprintf(stderr, "Đăng nhập thất bại: %s\n", err.text);
            pop3_close(client);
            mail_clear_secret(password, sizeof password);
            continue;
        }

        char sender_email[512];
        if (strchr(username, '@')) {
            snprintf(sender_email, sizeof sender_email, "%s", username);
        } else {
            snprintf(sender_email, sizeof sender_email, "%s@%s", username, domain);
        }

        SmtpConfig session_smtp = smtp_cfg;
        char smtp_user[256];
        if (smtp_auth) {
            const char *at = strchr(sender_email, '@');
            size_t ulen = at ? (size_t)(at - sender_email) : strlen(sender_email);
            if (ulen >= sizeof smtp_user)
                ulen = sizeof smtp_user - 1;
            memcpy(smtp_user, sender_email, ulen);
            smtp_user[ulen] = '\0';
            session_smtp.username = smtp_user;
            session_smtp.password = password;
        }

        printf("Đăng nhập thành công! Xin chào %s.\n", sender_email);

        int exit_app = 0;
        for (;;) {
            if (!pop3_is_connected(client)) {
                puts("\n[Cảnh báo] Kết nối POP3 đã bị ngắt. Vui lòng đăng nhập lại.");
                break;
            }
            printf("\n========== MENU CHÍNH (%s) ==========\n", sender_email);
            puts("1. Xem danh sách email (INBOX)");
            puts("2. Đọc nội dung email");
            puts("3. Tải tệp đính kèm từ email");
            puts("4. Gửi email");
            puts("5. Gửi email kèm tệp đính kèm");
            puts("6. Đăng xuất");
            puts("0. Thoát");

            char choice[16];
            if (prompt_line("Lựa chọn: ", choice, sizeof choice) != 0 ||
                strcmp(choice, "0") == 0) {
                exit_app = 1;
                break;
            }

            if (strcmp(choice, "1") == 0) {
                handle_inbox(client);
            } else if (strcmp(choice, "2") == 0) {
                handle_read_email(client, download_dir);
            } else if (strcmp(choice, "3") == 0) {
                handle_download_attachment(client, download_dir);
            } else if (strcmp(choice, "4") == 0) {
                compose_mail(&session_smtp, sender_email, 0);
            } else if (strcmp(choice, "5") == 0) {
                compose_mail(&session_smtp, sender_email, 1);
            } else if (strcmp(choice, "6") == 0) {
                puts("Đang đăng xuất...");
                break;
            } else {
                puts("Vui lòng chọn từ 0 đến 6.");
            }
        }

        pop3_quit(client, &err);
        mail_clear_secret(password, sizeof password);
        if (exit_app) {
            puts("Đã thoát chương trình.");
            return EXIT_SUCCESS;
        }
    }
}
