#define _POSIX_C_SOURCE 200809L

#include "attachment.h"
#include "../utils/base64.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int ci_eq(const char *a, const char *b)
{
    if (!a || !b)
        return 0;
    while (*a && *b) {
        unsigned char ca = (unsigned char)*a++;
        unsigned char cb = (unsigned char)*b++;
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb)
            return 0;
    }
    return *a == '\0' && *b == '\0';
}

int attachment_sanitize_name(const char *raw_name, char *out, size_t capacity)
{
    if (!out || capacity < 16)
        return -1;
    if (!raw_name || !*raw_name) {
        strcpy(out, "attachment.bin");
        return 0;
    }

    /* Lấy phần basename sau dấu / hoặc \ cuối cùng để chống path traversal */
    const char *base = raw_name;
    for (const char *p = raw_name; *p; ++p) {
        if (*p == '/' || *p == '\\')
            base = p + 1;
    }

    size_t n = 0;
    for (const char *p = base; *p && n + 1 < capacity; ++p) {
        unsigned char c = (unsigned char)*p;
        if (c < 32 || c == 127 || strchr("<>:\"/\\|?*", (char)c) != NULL) {
            out[n++] = '_';
        } else {
            out[n++] = (char)c;
        }
    }
    out[n] = '\0';

    /* Bỏ khoảng trắng đầu và khoảng trắng/dấu chấm ở cuối */
    size_t start = 0;
    while (out[start] == ' ')
        ++start;
    if (start) {
        memmove(out, out + start, n - start + 1);
        n -= start;
    }
    while (n > 0 && (out[n - 1] == ' ' || out[n - 1] == '.'))
        out[--n] = '\0';

    if (n == 0 || strcmp(out, ".") == 0 || strcmp(out, "..") == 0) {
        strcpy(out, "attachment.bin");
    }
    return 0;
}

int attachment_ensure_dir(const char *dir_path, MailError *error)
{
    if (!dir_path || !*dir_path)
        return mail_fail(error, "Thư mục lưu trữ không hợp lệ.");

    struct stat st;
    if (stat(dir_path, &st) == 0) {
        if (!S_ISDIR(st.st_mode))
            return mail_fail(error, "Đường dẫn '%s' tồn tại nhưng không phải thư mục.", dir_path);
        return 0;
    }
    if (mkdir(dir_path, 0755) != 0 && errno != EEXIST)
        return mail_fail(error, "Không tạo được thư mục '%s' (%s).", dir_path, strerror(errno));
    return 0;
}

int attachment_file_exists(const char *path)
{
    if (!path || !*path)
        return 0;
    return access(path, F_OK) == 0;
}

static int build_path(const char *dir, const char *name, char *out, size_t cap)
{
    size_t dlen = strlen(dir);
    const char *sep = (dlen > 0 && (dir[dlen - 1] == '/' || dir[dlen - 1] == '\\')) ? "" : "/";
    int n = snprintf(out, cap, "%s%s%s", dir, sep, name);
    return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

AttachmentSaveStatus attachment_save(const EmailAttachment *att,
                                     const char *download_dir,
                                     int overwrite_mode,
                                     char *saved_path, size_t saved_path_cap,
                                     size_t *bytes_written,
                                     MailError *error)
{
    MailError fallback;
    if (!error)
        error = &fallback;
    error->text[0] = '\0';

    if (!att || !download_dir || !*download_dir || !saved_path || saved_path_cap < 32) {
        mail_fail(error, "Tham số lưu tệp đính kèm không hợp lệ.");
        return ATTACH_ERROR;
    }

    if (attachment_ensure_dir(download_dir, error) != 0)
        return ATTACH_ERROR;

    char safe_name[256];
    if (attachment_sanitize_name(att->filename, safe_name, sizeof safe_name) != 0) {
        mail_fail(error, "Tên tệp đính kèm không hợp lệ.");
        return ATTACH_ERROR;
    }

    if (build_path(download_dir, safe_name, saved_path, saved_path_cap) != 0) {
        mail_fail(error, "Đường dẫn lưu tệp quá dài.");
        return ATTACH_ERROR;
    }

    if (attachment_file_exists(saved_path)) {
        if (overwrite_mode == 0) {
            return ATTACH_EXISTS;
        }
        if (overwrite_mode == 2) {
            const char *dot = strrchr(safe_name, '.');
            size_t stem_len = dot ? (size_t)(dot - safe_name) : strlen(safe_name);
            const char *ext = dot ? dot : "";
            int found = 0;
            for (int idx = 1; idx <= 9999; ++idx) {
                char candidate[300];
                int n = snprintf(candidate, sizeof candidate, "%.*s (%d)%s",
                                 (int)stem_len, safe_name, idx, ext);
                if (n <= 0 || (size_t)n >= sizeof candidate)
                    break;
                if (build_path(download_dir, candidate, saved_path, saved_path_cap) != 0)
                    break;
                if (!attachment_file_exists(saved_path)) {
                    found = 1;
                    break;
                }
            }
            if (!found) {
                mail_fail(error, "Không tìm được tên tệp mới không trùng trong '%s'.", download_dir);
                return ATTACH_ERROR;
            }
        }
    }

    unsigned char *decoded = NULL;
    const unsigned char *write_ptr = (const unsigned char *)att->raw_data;
    size_t write_len = att->raw_len;

    if (ci_eq(att->transfer_encoding, "base64")) {
        size_t need = 0;
        if (base64_decode(att->raw_data, att->raw_len, NULL, 0, &need) != 0) {
            mail_fail(error, "Dữ liệu Base64 của tệp '%s' bị lỗi.", safe_name);
            return ATTACH_ERROR;
        }
        decoded = malloc(need ? need : 1);
        if (!decoded) {
            mail_fail(error, "Không đủ bộ nhớ để giải mã tệp '%s'.", safe_name);
            return ATTACH_ERROR;
        }
        size_t actual = 0;
        if (base64_decode(att->raw_data, att->raw_len, decoded, need, &actual) != 0) {
            free(decoded);
            mail_fail(error, "Giải mã Base64 thất bại cho tệp '%s'.", safe_name);
            return ATTACH_ERROR;
        }
        write_ptr = decoded;
        write_len = actual;
    } else if (ci_eq(att->transfer_encoding, "quoted-printable")) {
        size_t need = 0;
        if (email_decode_quoted_printable(att->raw_data, att->raw_len, NULL, 0, &need) != 0) {
            mail_fail(error, "Dữ liệu Quoted-Printable của tệp '%s' bị lỗi.", safe_name);
            return ATTACH_ERROR;
        }
        decoded = malloc(need ? need : 1);
        if (!decoded) {
            mail_fail(error, "Không đủ bộ nhớ để giải mã tệp '%s'.", safe_name);
            return ATTACH_ERROR;
        }
        size_t actual = 0;
        if (email_decode_quoted_printable(att->raw_data, att->raw_len,
                                          decoded, need, &actual) != 0) {
            free(decoded);
            mail_fail(error, "Giải mã Quoted-Printable thất bại cho tệp '%s'.", safe_name);
            return ATTACH_ERROR;
        }
        write_ptr = decoded;
        write_len = actual;
    }

    FILE *fp = fopen(saved_path, "wb");
    if (!fp) {
        free(decoded);
        mail_fail(error, "Không mở được tệp '%s' để ghi (%s).", saved_path, strerror(errno));
        return ATTACH_ERROR;
    }

    if (write_len > 0 && fwrite(write_ptr, 1, write_len, fp) != write_len) {
        fclose(fp);
        free(decoded);
        mail_fail(error, "Ghi dữ liệu vào tệp '%s' thất bại.", saved_path);
        return ATTACH_ERROR;
    }
    if (fclose(fp) != 0) {
        free(decoded);
        mail_fail(error, "Lỗi hoàn tất ghi tệp '%s'.", saved_path);
        return ATTACH_ERROR;
    }

    free(decoded);
    if (bytes_written)
        *bytes_written = write_len;
    return ATTACH_OK;
}
