#include "email_parser.h"
#include "../utils/base64.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

static int ascii_tolower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (c - 'A' + 'a') : c;
}

static int ci_strncmp(const char *a, const char *b, size_t n)
{
    for (size_t i = 0; i < n; ++i) {
        int ca = ascii_tolower((unsigned char)a[i]);
        int cb = ascii_tolower((unsigned char)b[i]);
        if (ca != cb || !ca)
            return ca - cb;
    }
    return 0;
}

static int ci_strcmp(const char *a, const char *b)
{
    while (*a && *b) {
        int ca = ascii_tolower((unsigned char)*a++);
        int cb = ascii_tolower((unsigned char)*b++);
        if (ca != cb)
            return ca - cb;
    }
    return ascii_tolower((unsigned char)*a) - ascii_tolower((unsigned char)*b);
}

static const char *ci_strstr(const char *haystack, const char *needle)
{
    size_t nlen = strlen(needle);
    if (!nlen)
        return haystack;
    for (const char *p = haystack; *p; ++p) {
        if (ci_strncmp(p, needle, nlen) == 0)
            return p;
    }
    return NULL;
}

static char *dup_range(const char *s, size_t len)
{
    char *out = malloc(len + 1);
    if (!out)
        return NULL;
    if (len)
        memcpy(out, s, len);
    out[len] = '\0';
    return out;
}

static char *dup_str(const char *s)
{
    return dup_range(s ? s : "", s ? strlen(s) : 0);
}

static int hex_val(unsigned char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

int email_decode_quoted_printable(const char *in, size_t in_len,
                                  unsigned char *out, size_t capacity,
                                  size_t *written)
{
    if (!written || (!in && in_len))
        return -1;
    size_t n = 0;
    for (size_t i = 0; i < in_len; ++i) {
        unsigned char c = (unsigned char)in[i];
        if (c == '=') {
            if (i + 1 < in_len && in[i + 1] == '\n') {
                ++i; /* soft line break LF */
                continue;
            }
            if (i + 2 < in_len && in[i + 1] == '\r' && in[i + 2] == '\n') {
                i += 2; /* soft line break CRLF */
                continue;
            }
            if (i + 2 < in_len) {
                int hi = hex_val((unsigned char)in[i + 1]);
                int lo = hex_val((unsigned char)in[i + 2]);
                if (hi >= 0 && lo >= 0) {
                    if (out) {
                        if (n >= capacity)
                            return -1;
                        out[n] = (unsigned char)((hi << 4) | lo);
                    }
                    ++n;
                    i += 2;
                    continue;
                }
            }
        }
        if (out) {
            if (n >= capacity)
                return -1;
            out[n] = c;
        }
        ++n;
    }
    *written = n;
    return 0;
}

/* Giải mã RFC 2047 encoded-word: =?charset?B|Q?text?= */
static char *decode_rfc2047(const char *src)
{
    if (!src)
        return dup_str("");
    size_t len = strlen(src);
    char *out = malloc(len + 1);
    if (!out)
        return NULL;
    size_t out_n = 0;
    size_t i = 0;
    int prev_was_encoded = 0;

    while (i < len) {
        /* RFC 2047: khoảng trắng giữa 2 encoded-word liền kề được bỏ qua */
        if (prev_was_encoded && (src[i] == ' ' || src[i] == '\t')) {
            size_t ws = i;
            while (ws < len && (src[ws] == ' ' || src[ws] == '\t'))
                ++ws;
            if (ws + 2 < len && src[ws] == '=' && src[ws + 1] == '?') {
                i = ws;
            }
        }

        if (i + 8 < len && src[i] == '=' && src[i + 1] == '?') {
            const char *q1 = strchr(src + i + 2, '?');
            if (q1 && (q1[1] == 'B' || q1[1] == 'b' || q1[1] == 'Q' || q1[1] == 'q') &&
                q1[2] == '?') {
                const char *payload = q1 + 3;
                const char *end = strstr(payload, "?=");
                if (end) {
                    size_t plen = (size_t)(end - payload);
                    int ok = 0;
                    if (q1[1] == 'B' || q1[1] == 'b') {
                        size_t dec_len = 0;
                        if (base64_decode(payload, plen, NULL, 0, &dec_len) == 0 &&
                            out_n + dec_len <= len) {
                            size_t w = 0;
                            if (base64_decode(payload, plen,
                                              (unsigned char *)(out + out_n),
                                              len - out_n, &w) == 0) {
                                out_n += w;
                                ok = 1;
                            }
                        }
                    } else {
                        for (size_t k = 0; k < plen; ++k) {
                            if (payload[k] == '_') {
                                out[out_n++] = ' ';
                            } else if (payload[k] == '=' && k + 2 < plen &&
                                       hex_val((unsigned char)payload[k + 1]) >= 0 &&
                                       hex_val((unsigned char)payload[k + 2]) >= 0) {
                                out[out_n++] = (char)((hex_val((unsigned char)payload[k + 1]) << 4) |
                                                      hex_val((unsigned char)payload[k + 2]));
                                k += 2;
                            } else {
                                out[out_n++] = payload[k];
                            }
                        }
                        ok = 1;
                    }
                    if (ok) {
                        i = (size_t)((end + 2) - src);
                        prev_was_encoded = 1;
                        continue;
                    }
                }
            }
        }
        out[out_n++] = src[i++];
        prev_was_encoded = 0;
    }
    out[out_n] = '\0';
    return out;
}

/* Giải mã percent-encoding trong RFC 2231 (ví dụ UTF-8''B%C3%A1o%20c%C3%A1o.pdf) */
static char *decode_rfc2231_value(const char *val)
{
    const char *p = val;
    const char *q1 = strchr(p, '\'');
    if (q1) {
        const char *q2 = strchr(q1 + 1, '\'');
        if (q2)
            p = q2 + 1;
    }
    size_t len = strlen(p);
    char *out = malloc(len + 1);
    if (!out)
        return NULL;
    size_t n = 0;
    for (size_t i = 0; i < len; ++i) {
        if (p[i] == '%' && i + 2 < len) {
            int hi = hex_val((unsigned char)p[i + 1]);
            int lo = hex_val((unsigned char)p[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out[n++] = (char)((hi << 4) | lo);
                i += 2;
                continue;
            }
        }
        out[n++] = p[i];
    }
    out[n] = '\0';
    return out;
}

/* Tách phần header và body từ dữ liệu thô (dòng trống \r\n\r\n hoặc \n\n). */
static void split_header_body(const char *raw, size_t raw_len,
                              const char **hdr, size_t *hdr_len,
                              const char **body, size_t *body_len)
{
    *hdr = raw;
    *hdr_len = raw_len;
    *body = raw + raw_len;
    *body_len = 0;

    for (size_t i = 0; i < raw_len; ++i) {
        if (i + 3 < raw_len && raw[i] == '\r' && raw[i + 1] == '\n' &&
            raw[i + 2] == '\r' && raw[i + 3] == '\n') {
            *hdr_len = i;
            *body = raw + i + 4;
            *body_len = raw_len - (i + 4);
            return;
        }
        if (i + 1 < raw_len && raw[i] == '\n' && raw[i + 1] == '\n') {
            *hdr_len = i;
            *body = raw + i + 2;
            *body_len = raw_len - (i + 2);
            return;
        }
    }
}

/* Trích giá trị của 1 trường header (có unfold các dòng tiếp nối bắt đầu bằng space/tab). */
static char *extract_header(const char *hdr, size_t hdr_len, const char *name)
{
    size_t name_len = strlen(name);
    size_t pos = 0;
    while (pos < hdr_len) {
        size_t line_start = pos;
        while (pos < hdr_len && hdr[pos] != '\n')
            ++pos;
        size_t line_end = pos;
        if (line_end > line_start && hdr[line_end - 1] == '\r')
            --line_end;
        if (pos < hdr_len && hdr[pos] == '\n')
            ++pos;

        size_t line_len = line_end - line_start;
        if (line_len > name_len &&
            ci_strncmp(hdr + line_start, name, name_len) == 0 &&
            hdr[line_start + name_len] == ':') {
            size_t val_start = line_start + name_len + 1;
            while (val_start < line_end &&
                   (hdr[val_start] == ' ' || hdr[val_start] == '\t'))
                ++val_start;

            size_t cap = (line_end - val_start) + 64;
            char *val = malloc(cap);
            if (!val)
                return NULL;
            size_t n = line_end - val_start;
            memcpy(val, hdr + val_start, n);

            /* Gộp các dòng folded tiếp theo (bắt đầu bằng space hoặc tab) */
            while (pos < hdr_len && (hdr[pos] == ' ' || hdr[pos] == '\t')) {
                size_t fstart = pos;
                while (pos < hdr_len && hdr[pos] != '\n')
                    ++pos;
                size_t fend = pos;
                if (fend > fstart && hdr[fend - 1] == '\r')
                    --fend;
                if (pos < hdr_len && hdr[pos] == '\n')
                    ++pos;
                while (fstart < fend && (hdr[fstart] == ' ' || hdr[fstart] == '\t'))
                    ++fstart;
                size_t flen = fend - fstart;
                if (n + 1 + flen + 1 > cap) {
                    cap = (n + 1 + flen + 1) * 2;
                    char *grown = realloc(val, cap);
                    if (!grown) {
                        free(val);
                        return NULL;
                    }
                    val = grown;
                }
                val[n++] = ' ';
                memcpy(val + n, hdr + fstart, flen);
                n += flen;
            }
            while (n > 0 && (val[n - 1] == ' ' || val[n - 1] == '\t'))
                --n;
            val[n] = '\0';
            return val;
        }
    }
    return NULL;
}

/* Trích tham số (ví dụ boundary, filename, filename*, name) từ chuỗi header. */
static char *extract_param(const char *header_val, const char *param_name)
{
    if (!header_val)
        return NULL;
    size_t plen = strlen(param_name);
    const char *p = header_val;
    while ((p = strchr(p, ';')) != NULL) {
        ++p;
        while (*p == ' ' || *p == '\t')
            ++p;
        if (ci_strncmp(p, param_name, plen) == 0) {
            const char *eq = p + plen;
            while (*eq == ' ' || *eq == '\t')
                ++eq;
            if (*eq != '=')
                continue;
            ++eq;
            while (*eq == ' ' || *eq == '\t')
                ++eq;
            if (*eq == '"') {
                ++eq;
                size_t cap = strlen(eq) + 1;
                char *out = malloc(cap);
                if (!out)
                    return NULL;
                size_t n = 0;
                while (*eq && *eq != '"') {
                    if (*eq == '\\' && eq[1])
                        ++eq;
                    out[n++] = *eq++;
                }
                out[n] = '\0';
                return out;
            } else {
                const char *end = eq;
                while (*end && *end != ';' && *end != '\r' && *end != '\n')
                    ++end;
                while (end > eq && (end[-1] == ' ' || end[-1] == '\t'))
                    --end;
                return dup_range(eq, (size_t)(end - eq));
            }
        }
    }
    return NULL;
}

static char *decode_part_text(const char *body, size_t body_len, const char *encoding)
{
    if (!encoding || !*encoding || ci_strcmp(encoding, "7bit") == 0 ||
        ci_strcmp(encoding, "8bit") == 0 || ci_strcmp(encoding, "binary") == 0) {
        return dup_range(body, body_len);
    }
    if (ci_strcmp(encoding, "base64") == 0) {
        size_t need = 0;
        if (base64_decode(body, body_len, NULL, 0, &need) != 0)
            return dup_range(body, body_len);
        unsigned char *buf = malloc(need + 1);
        if (!buf)
            return NULL;
        size_t w = 0;
        if (base64_decode(body, body_len, buf, need, &w) != 0) {
            free(buf);
            return dup_range(body, body_len);
        }
        buf[w] = '\0';
        return (char *)buf;
    }
    if (ci_strcmp(encoding, "quoted-printable") == 0) {
        size_t need = 0;
        if (email_decode_quoted_printable(body, body_len, NULL, 0, &need) != 0)
            return dup_range(body, body_len);
        unsigned char *buf = malloc(need + 1);
        if (!buf)
            return NULL;
        size_t w = 0;
        if (email_decode_quoted_printable(body, body_len, buf, need, &w) != 0) {
            free(buf);
            return dup_range(body, body_len);
        }
        buf[w] = '\0';
        return (char *)buf;
    }
    return dup_range(body, body_len);
}

static int add_attachment(ParsedEmail *out, const char *filename,
                          const char *content_type, const char *encoding,
                          const char *raw_data, size_t raw_len)
{
    EmailAttachment *grown = realloc(out->attachments,
                                     (out->attachment_count + 1) * sizeof *grown);
    if (!grown)
        return -1;
    out->attachments = grown;
    EmailAttachment *att = &out->attachments[out->attachment_count];
    att->filename = dup_str(filename && *filename ? filename : "attachment.bin");
    att->content_type = dup_str(content_type && *content_type ? content_type
                                                              : "application/octet-stream");
    att->transfer_encoding = dup_str(encoding && *encoding ? encoding : "7bit");
    att->raw_data = raw_data;
    att->raw_len = raw_len;
    if (!att->filename || !att->content_type || !att->transfer_encoding) {
        free(att->filename);
        free(att->content_type);
        free(att->transfer_encoding);
        return -1;
    }
    ++out->attachment_count;
    return 0;
}

static char *extract_attachment_filename(const char *disp, const char *ctype)
{
    char *star = extract_param(disp, "filename*");
    if (star) {
        char *dec = decode_rfc2231_value(star);
        free(star);
        return dec;
    }
    char *fname = extract_param(disp, "filename");
    if (fname) {
        char *dec = decode_rfc2047(fname);
        free(fname);
        return dec;
    }
    char *nstar = extract_param(ctype, "name*");
    if (nstar) {
        char *dec = decode_rfc2231_value(nstar);
        free(nstar);
        return dec;
    }
    char *name = extract_param(ctype, "name");
    if (name) {
        char *dec = decode_rfc2047(name);
        free(name);
        return dec;
    }
    return NULL;
}

static const char *find_boundary_line(const char *data, size_t len,
                                      const char *marker, size_t marker_len)
{
    for (size_t i = 0; i + marker_len <= len; ++i) {
        if (i == 0 || data[i - 1] == '\n') {
            if (memcmp(data + i, marker, marker_len) == 0) {
                size_t after = i + marker_len;
                if (after == len || data[after] == '\r' || data[after] == '\n' ||
                    data[after] == ' ' || data[after] == '\t' ||
                    (after + 1 < len && data[after] == '-' && data[after + 1] == '-')) {
                    return data + i;
                }
            }
        }
    }
    return NULL;
}

static int parse_mime_entity(const char *entity, size_t entity_len,
                             ParsedEmail *out, int depth)
{
    if (depth > 8)
        return 0;

    const char *hdr = NULL, *body = NULL;
    size_t hdr_len = 0, body_len = 0;
    split_header_body(entity, entity_len, &hdr, &hdr_len, &body, &body_len);

    char *ctype = extract_header(hdr, hdr_len, "Content-Type");
    char *cdisp = extract_header(hdr, hdr_len, "Content-Disposition");
    char *cenc  = extract_header(hdr, hdr_len, "Content-Transfer-Encoding");

    /* Tách media type chính (trước dấu ;) */
    char media[128] = "text/plain";
    if (ctype) {
        size_t n = 0;
        const char *p = ctype;
        while (*p == ' ' || *p == '\t')
            ++p;
        while (*p && *p != ';' && *p != ' ' && *p != '\t' && n + 1 < sizeof media)
            media[n++] = (char)ascii_tolower((unsigned char)*p++);
        media[n] = '\0';
    }

    int status = 0;
    if (strncmp(media, "multipart/", 10) == 0) {
        char *boundary = extract_param(ctype, "boundary");
        if (boundary && *boundary) {
            size_t blen = strlen(boundary);
            char *marker = malloc(blen + 3);
            if (marker) {
                marker[0] = '-';
                marker[1] = '-';
                memcpy(marker + 2, boundary, blen + 1);
                size_t mlen = blen + 2;

                const char *cur = body;
                const char *end = body + body_len;
                const char *pos = find_boundary_line(cur, (size_t)(end - cur), marker, mlen);
                while (pos) {
                    const char *after_m = pos + mlen;
                    if (after_m + 1 < end && after_m[0] == '-' && after_m[1] == '-')
                        break; /* closing boundary --BOUNDARY-- */

                    /* Bỏ qua phần còn lại của dòng boundary */
                    while (after_m < end && *after_m != '\n')
                        ++after_m;
                    if (after_m < end && *after_m == '\n')
                        ++after_m;

                    const char *next = find_boundary_line(after_m, (size_t)(end - after_m),
                                                          marker, mlen);
                    const char *part_end = next ? next : end;
                    /* CRLF ngay trước boundary thuộc về boundary theo RFC 2046 */
                    if (part_end > after_m && part_end[-1] == '\n')
                        --part_end;
                    if (part_end > after_m && part_end[-1] == '\r')
                        --part_end;

                    if (parse_mime_entity(after_m, (size_t)(part_end - after_m),
                                          out, depth + 1) != 0) {
                        status = -1;
                        break;
                    }
                    pos = next;
                }
                free(marker);
            }
        }
        free(boundary);
    } else {
        int is_attachment = 0;
        if (cdisp && ci_strstr(cdisp, "attachment") != NULL)
            is_attachment = 1;
        char *filename = extract_attachment_filename(cdisp, ctype);
        if (filename && *filename &&
            strcmp(media, "text/plain") != 0 && strcmp(media, "text/html") != 0)
            is_attachment = 1;
        if (is_attachment) {
            status = add_attachment(out, filename, media, cenc, body, body_len);
        } else if (strcmp(media, "text/plain") == 0) {
            if (!out->body_text)
                out->body_text = decode_part_text(body, body_len, cenc);
        } else if (strcmp(media, "text/html") == 0) {
            if (!out->body_html)
                out->body_html = decode_part_text(body, body_len, cenc);
        } else if (filename && *filename) {
            status = add_attachment(out, filename, media, cenc, body, body_len);
        }
        free(filename);
    }

    free(ctype);
    free(cdisp);
    free(cenc);
    return status;
}

int email_parse_headers(const char *raw, size_t raw_len, ParsedEmail *out)
{
    if (!raw || !out)
        return -1;
    memset(out, 0, sizeof *out);

    const char *hdr = NULL, *body = NULL;
    size_t hdr_len = 0, body_len = 0;
    split_header_body(raw, raw_len, &hdr, &hdr_len, &body, &body_len);

    char *from = extract_header(hdr, hdr_len, "From");
    char *to   = extract_header(hdr, hdr_len, "To");
    char *subj = extract_header(hdr, hdr_len, "Subject");
    char *date = extract_header(hdr, hdr_len, "Date");

    out->from    = decode_rfc2047(from ? from : "(Không rõ)");
    out->to      = decode_rfc2047(to ? to : "(Không rõ)");
    out->subject = decode_rfc2047(subj ? subj : "(Không có tiêu đề)");
    out->date    = dup_str(date ? date : "(Không rõ)");

    free(from);
    free(to);
    free(subj);
    free(date);
    return 0;
}

char *email_strip_html(const char *html)
{
    if (!html)
        return dup_str("");
    size_t len = strlen(html);
    char *out = malloc(len + 1);
    if (!out)
        return NULL;
    size_t n = 0;
    int in_tag = 0;
    int skip_block = 0;

    for (size_t i = 0; i < len; ++i) {
        if (html[i] == '<') {
            if (ci_strncmp(html + i, "<script", 7) == 0 ||
                ci_strncmp(html + i, "<style", 6) == 0) {
                skip_block = 1;
            } else if (ci_strncmp(html + i, "</script", 8) == 0 ||
                       ci_strncmp(html + i, "</style", 7) == 0) {
                skip_block = 0;
            } else if (!skip_block &&
                       (ci_strncmp(html + i, "<br", 3) == 0 ||
                        ci_strncmp(html + i, "</p", 3) == 0 ||
                        ci_strncmp(html + i, "</div", 5) == 0 ||
                        ci_strncmp(html + i, "</li", 4) == 0)) {
                out[n++] = '\n';
            }
            in_tag = 1;
            continue;
        }
        if (html[i] == '>') {
            in_tag = 0;
            continue;
        }
        if (in_tag || skip_block)
            continue;
        if (html[i] == '&') {
            if (ci_strncmp(html + i, "&nbsp;", 6) == 0) {
                out[n++] = ' ';
                i += 5;
                continue;
            }
            if (ci_strncmp(html + i, "&amp;", 5) == 0) {
                out[n++] = '&';
                i += 4;
                continue;
            }
            if (ci_strncmp(html + i, "&lt;", 4) == 0) {
                out[n++] = '<';
                i += 3;
                continue;
            }
            if (ci_strncmp(html + i, "&gt;", 4) == 0) {
                out[n++] = '>';
                i += 3;
                continue;
            }
            if (ci_strncmp(html + i, "&quot;", 6) == 0) {
                out[n++] = '"';
                i += 5;
                continue;
            }
        }
        out[n++] = html[i];
    }
    out[n] = '\0';
    return out;
}

int email_parse(const char *raw, size_t raw_len, ParsedEmail *out, MailError *error)
{
    MailError fallback;
    if (!error)
        error = &fallback;
    error->text[0] = '\0';

    if (!raw || !out)
        return mail_fail(error, "Dữ liệu email đầu vào không hợp lệ.");

    email_parse_headers(raw, raw_len, out);
    if (parse_mime_entity(raw, raw_len, out, 0) != 0) {
        email_free(out);
        return mail_fail(error, "Không đủ bộ nhớ khi phân tích cấu trúc MIME.");
    }

    if (!out->body_text && out->body_html) {
        out->body_text = email_strip_html(out->body_html);
        out->is_html_only = 1;
    }
    return 0;
}

void email_free(ParsedEmail *email)
{
    if (!email)
        return;
    free(email->from);
    free(email->to);
    free(email->subject);
    free(email->date);
    free(email->body_text);
    free(email->body_html);
    for (size_t i = 0; i < email->attachment_count; ++i) {
        free(email->attachments[i].filename);
        free(email->attachments[i].content_type);
        free(email->attachments[i].transfer_encoding);
    }
    free(email->attachments);
    memset(email, 0, sizeof *email);
}
