#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#define _FILE_OFFSET_BITS 64
#endif

#include "mime_writer.h"
#include "../utils/base64.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

#ifdef _WIN32
#include <io.h>
#include <windows.h>
#define strcasecmp _stricmp
#else
#include <fcntl.h>
#include <strings.h>
#include <unistd.h>
#endif

typedef struct {
    FILE *stream;
    const char *name;
    uint64_t bytes;
} Attachment;

struct MimeMessage {
    const MailMessage *mail;
    Attachment *files;
    char date[64];
    char boundary[64];
    char *body;
    int encode_body;
    uint64_t size;
};

typedef struct {
    MimeLineWriter writer;
    void *context;
    MailError *error;
    uint64_t size;
} Output;

static int alnum_ascii(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9');
}

/* Nhận địa chỉ dạng user@domain, kể cả miền nội bộ một nhãn như localhost. */
int mail_address_valid(const char *address)
{
    if (!address || strlen(address) > 254)
        return 0;
    const char *at = strchr(address, '@');
    if (!at || at == address || at - address > 64 || address[0] == '.' || at[-1] == '.')
        return 0;
    for (const char *p = address; p < at; ++p) {
        if (!alnum_ascii((unsigned char)*p) && !strchr(".!#$%&'*+/=?^_`{|}~-", *p))
            return 0;
        if (*p == '.' && p[1] == '.')
            return 0;
    }
    size_t label = 0;
    for (const char *p = at + 1; ; ++p) {
        if (*p == '.' || *p == '\0') {
            if (!label || p[-1] == '-')
                return 0;
            if (!*p)
                return 1;
            label = 0;
        } else if (alnum_ascii((unsigned char)*p) || (*p == '-' && label)) {
            if (++label > 63)
                return 0;
        } else {
            return 0;
        }
    }
}

static int safe_header(const char *s)
{
    for (; *s; ++s)
        if ((unsigned char)*s < 32 || *s == 127)
            return 0;
    return 1;
}

static int open_attachment(Attachment *file, const char *path, MailError *error)
{
    if (!path || !*path)
        return mail_fail(error, "Thiếu đường dẫn tệp đính kèm.");
    const char *name = path;
    for (const char *p = path; *p; ++p)
        if (*p == '/' || *p == '\\')
            name = p + 1;
    if (!*name || !safe_header(name) || strlen(name) > 255 ||
        !strcmp(name, ".") || !strcmp(name, ".."))
        return mail_fail(error, "Tên tệp đính kèm không hợp lệ hoặc dài quá 255 byte.");
    file->name = name;

#ifdef _WIN32
    int len = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, NULL, 0);
    if (!len)
        return mail_fail(error, "Đường dẫn không đúng UTF-8.");
    wchar_t *wide = malloc((size_t)len * sizeof *wide);
    if (!wide)
        return mail_fail(error, "Không đủ bộ nhớ cho đường dẫn.");
    MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, len);
    file->stream = _wfopen(wide, L"rb");
    free(wide);
    if (!file->stream)
        return mail_fail(error, "Không mở được %s (%s).", name, strerror(errno));
    struct __stat64 st;
    if (_fstat64(_fileno(file->stream), &st) || (st.st_mode & _S_IFMT) != _S_IFREG)
        return mail_fail(error, "%s không phải tệp thông thường.", name);
#else
    int fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd == -1)
        return mail_fail(error, "Không mở được %s (%s).", name, strerror(errno));
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode)) {
        close(fd);
        return mail_fail(error, "%s không phải tệp thông thường.", name);
    }
    file->stream = fdopen(fd, "rb");
    if (!file->stream) {
        close(fd);
        return mail_fail(error, "Không đọc được %s.", name);
    }
#endif
    if (st.st_size < 0)
        return mail_fail(error, "Không lấy được kích thước của %s.", name);
    file->bytes = (uint64_t)st.st_size;
    return 0;
}

static const char *media_type(const char *name)
{
    static const struct { const char *ext, *type; } types[] = {
        {".pdf", "application/pdf"}, {".txt", "text/plain"},
        {".png", "image/png"}, {".jpg", "image/jpeg"}, {".jpeg", "image/jpeg"},
        {".gif", "image/gif"}, {".webp", "image/webp"}, {".zip", "application/zip"},
        {".csv", "text/csv"}, {".mp3", "audio/mpeg"}, {".mp4", "video/mp4"}
    };
    const char *ext = strrchr(name, '.');
    if (ext)
        for (size_t i = 0; i < sizeof types / sizeof types[0]; ++i)
            if (!strcasecmp(ext, types[i].ext))
                return types[i].type;
    return "application/octet-stream";
}

static int add_size(Output *out, uint64_t bytes)
{
    if (bytes > UINT64_MAX - out->size)
        return mail_fail(out->error, "Tổng kích thước thư quá lớn.");
    out->size += bytes;
    return 0;
}

/* Dùng chung một bộ tạo MIME cho lượt tính SIZE và lượt truyền DATA. */
static int emit(Output *out, const char *line, size_t length)
{
    if (length > 998)
        return mail_fail(out->error, "Dòng MIME vượt quá 998 byte.");
    if (add_size(out, length + 2) < 0)
        return -1;
    return out->writer ? out->writer(out->context, line, length) : 0;
}

static int linef(Output *out, const char *format, ...)
{
    char buffer[1000];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(buffer, sizeof buffer, format, args);
    va_end(args);
    if (n < 0 || (size_t)n >= sizeof buffer)
        return mail_fail(out->error, "Không tạo được dòng MIME.");
    return emit(out, buffer, (size_t)n);
}

static int write_subject(Output *out, const char *subject)
{
    size_t left = strlen(subject);
    int encode = left > 68 || strstr(subject, "=?") != NULL ||
                 (left && (subject[0] == ' ' || subject[left - 1] == ' '));
    for (size_t i = 0; i < left && !encode; ++i)
        encode = (unsigned char)subject[i] >= 128;
    if (!encode)
        return linef(out, "Subject: %s", subject);

    /* RFC 2047. Gấp dòng giữa các encoded-word, không cắt ký tự UTF-8. */
    const char *prefix = "Subject: ";
    while (left) {
        size_t chunk = left < 42 ? left : 42;
        while (chunk && chunk < left && (subject[chunk] & 0xc0) == 0x80)
            --chunk;
        char word[57];
        if (!chunk || base64_encode(subject, chunk, word, sizeof word))
            return mail_fail(out->error, "Không mã hóa được tiêu đề.");
        if (linef(out, "%s=?UTF-8?B?%s?=", prefix, word))
            return -1;
        prefix = " ";
        subject += chunk;
        left -= chunk;
    }
    return 0;
}

static int write_disposition(Output *out, const char *name)
{
    int utf8 = 0;
    for (const char *p = name; *p; ++p)
        if ((unsigned char)*p >= 128)
            utf8 = 1;

    /* Giữ nguyên khoảng trắng trong tên ASCII. Tên UTF-8 dùng RFC 2231. */
    char encoded[3 * 255 + 1];
    size_t n = 0;
    const char *hex = "0123456789ABCDEF";
    for (; *name; ++name) {
        unsigned char c = (unsigned char)*name;
        if (utf8 && !alnum_ascii(c) && !strchr("._-", c)) {
            encoded[n++] = '%';
            encoded[n++] = hex[c >> 4];
            encoded[n++] = hex[c & 15];
        } else {
            if (c == '"' || c == '\\')
                encoded[n++] = '\\';
            encoded[n++] = (char)c;
        }
    }
    encoded[n] = '\0';
    if (utf8)
        return linef(out, "Content-Disposition: attachment; filename*=UTF-8''%s", encoded);
    return linef(out, "Content-Disposition: attachment; filename=\"%s\"", encoded);
}

static int base64_line(Output *out, const void *data, size_t len)
{
    char encoded[77];
    if (base64_encode(data, len, encoded, sizeof encoded))
        return mail_fail(out->error, "Không mã hóa được Base64.");
    return emit(out, encoded, strlen(encoded));
}

static int write_attachment(Output *out, const Attachment *file)
{
    if (linef(out, "Content-Type: %s", media_type(file->name)) ||
        write_disposition(out, file->name) ||
        linef(out, "Content-Transfer-Encoding: base64") || emit(out, "", 0))
        return -1;

    /* Với tệp rỗng vẫn cần CRLF trước boundary của phần kế tiếp. */
    if (!file->bytes && emit(out, "", 0))
        return -1;

    /* 57 byte nhị phân tạo 76 ký tự Base64, sau đó là CRLF. */
    if (!out->writer) {
        uint64_t groups = (file->bytes + 2) / 3;
        uint64_t lines = (file->bytes + 56) / 57;
        return add_size(out, 4 * groups + 2 * lines);
    }
    uint64_t left = file->bytes;
    unsigned char bytes[57];
    while (left) {
        size_t n = left > sizeof bytes ? sizeof bytes : (size_t)left;
        if (fread(bytes, 1, n, file->stream) != n)
            return mail_fail(out->error, "Không đọc đủ dữ liệu của %s.", file->name);
        if (base64_line(out, bytes, n))
            return -1;
        left -= n;
    }
    if (fgetc(file->stream) != EOF || ferror(file->stream))
        return mail_fail(out->error, "Tệp %s thay đổi hoặc gặp lỗi khi đọc.", file->name);
    return 0;
}

static int prepare_body(MimeMessage *mime, MailError *error)
{
    const char *src = mime->mail->body;
    size_t length = strlen(src);
    if (length > (SIZE_MAX - 1) / 2 || !(mime->body = malloc(2 * length + 1)))
        return mail_fail(error, "Không đủ bộ nhớ cho nội dung thư.");

    size_t n = 0, columns = 0;
    for (; *src; ++src) {
        unsigned char c = (unsigned char)*src;
        if (c == '\r' || c == '\n') {
            if (c == '\r' && src[1] == '\n')
                ++src;
            mime->body[n++] = '\r';
            mime->body[n++] = '\n';
            columns = 0;
        } else {
            mime->body[n++] = (char)c;
            if (++columns > 998 || c >= 127 || (c < 32 && c != '\t'))
                mime->encode_body = 1;
        }
    }
    mime->body[n] = '\0';
    if (mime->mail->attachment_count && strstr(mime->body, mime->boundary))
        mime->encode_body = 1;
    return 0;
}

static int write_body(Output *out, const MimeMessage *mime)
{
    if (linef(out, "Content-Type: text/plain; charset=UTF-8") ||
        linef(out, "Content-Transfer-Encoding: %s", mime->encode_body ? "base64" : "7bit") ||
        emit(out, "", 0))
        return -1;

    const char *p = mime->body;
    if (mime->encode_body) {
        size_t left = strlen(p);
        while (left) {
            size_t n = left > 57 ? 57 : left;
            if (base64_line(out, p, n))
                return -1;
            p += n;
            left -= n;
        }
        return 0;
    }

    const char *end;
    while ((end = strstr(p, "\r\n")) != NULL) {
        if (emit(out, p, (size_t)(end - p)))
            return -1;
        p = end + 2;
    }
    /* Với multipart, CRLF sát boundary thuộc về chính boundary. */
    if (*p || mime->mail->attachment_count)
        return emit(out, p, strlen(p));
    return 0;
}

static int render(Output *out, const MimeMessage *mime)
{
    const MailMessage *mail = mime->mail;
    if (linef(out, "From: %s", mail->from) || linef(out, "To: %s", mail->to) ||
        linef(out, "Date: %s", mime->date) || write_subject(out, mail->subject) ||
        linef(out, "MIME-Version: 1.0"))
        return -1;
    if (!mail->attachment_count)
        return write_body(out, mime);

    if (linef(out, "Content-Type: multipart/mixed; boundary=\"%s\"", mime->boundary) ||
        emit(out, "", 0) || linef(out, "--%s", mime->boundary) || write_body(out, mime))
        return -1;
    for (size_t i = 0; i < mail->attachment_count; ++i)
        if (linef(out, "--%s", mime->boundary) || write_attachment(out, &mime->files[i]))
            return -1;
    return linef(out, "--%s--", mime->boundary);
}

MimeMessage *mime_prepare(const MailMessage *mail, MailError *error)
{
    if (!mail || !mail_address_valid(mail->from) || !mail_address_valid(mail->to)) {
        mail_fail(error, "Địa chỉ người gửi hoặc người nhận không hợp lệ.");
        return NULL;
    }
    if (!mail->subject || !safe_header(mail->subject) || !mail->body ||
        (mail->attachment_count && !mail->attachments)) {
        mail_fail(error, "Thiếu dữ liệu thư hoặc tiêu đề có ký tự điều khiển.");
        return NULL;
    }
    if (!*mail->body && !mail->attachment_count) {
        mail_fail(error, "Hãy nhập nội dung hoặc đính kèm tệp.");
        return NULL;
    }

    MimeMessage *mime = calloc(1, sizeof *mime);
    if (!mime) {
        mail_fail(error, "Không đủ bộ nhớ cho thư.");
        return NULL;
    }
    mime->mail = mail;
    time_t now = time(NULL);
    struct tm *utc = gmtime(&now);
    if (!utc) {
        mail_fail(error, "Không xác định được thời gian gửi.");
        goto fail;
    }
    static const char *months[] = {"Jan","Feb","Mar","Apr","May","Jun",
                                    "Jul","Aug","Sep","Oct","Nov","Dec"};
    snprintf(mime->date, sizeof mime->date, "%02d %s %04d %02d:%02d:%02d +0000",
             utc->tm_mday, months[utc->tm_mon], utc->tm_year + 1900,
             utc->tm_hour, utc->tm_min, utc->tm_sec);
    snprintf(mime->boundary, sizeof mime->boundary, "=_LocalMail_%llx_%lx",
             (unsigned long long)now, (unsigned long)clock());
    if (prepare_body(mime, error))
        goto fail;
    if (mail->attachment_count) {
        mime->files = calloc(mail->attachment_count, sizeof *mime->files);
        if (!mime->files) {
            mail_fail(error, "Không đủ bộ nhớ cho danh sách tệp.");
            goto fail;
        }
        for (size_t i = 0; i < mail->attachment_count; ++i)
            if (open_attachment(&mime->files[i], mail->attachments[i], error))
                goto fail;
    }
    Output count = {.error = error};
    if (render(&count, mime))
        goto fail;
    mime->size = count.size;
    return mime;

fail:
    mime_free(mime);
    return NULL;
}

uint64_t mime_size(const MimeMessage *mime)
{
    return mime->size;
}

int mime_write(MimeMessage *mime, MimeLineWriter writer, void *context, MailError *error)
{
    Output out = {.writer = writer, .context = context, .error = error};
    if (render(&out, mime))
        return -1;
    if (out.size != mime->size)
        return mail_fail(error, "Kích thước thư đã thay đổi khi gửi.");
    return 0;
}

void mime_free(MimeMessage *mime)
{
    if (!mime)
        return;
    if (mime->files)
        for (size_t i = 0; i < mime->mail->attachment_count; ++i)
            if (mime->files[i].stream)
                fclose(mime->files[i].stream);
    free(mime->files);
    free(mime->body);
    free(mime);
}
