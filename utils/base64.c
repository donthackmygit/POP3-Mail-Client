#include "base64.h"

static const char alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

int base64_encode(const void *data, size_t len, char *out, size_t capacity)
{
    const unsigned char *p = data;
    size_t groups = len / 3 + (len % 3 != 0);
    if ((!data && len) || !out || !capacity || groups > (capacity - 1) / 4)
        return -1;

    size_t n = 0;
    while (len) {
        unsigned a = p[0];
        unsigned b = len > 1 ? p[1] : 0;
        unsigned c = len > 2 ? p[2] : 0;
        out[n++] = alphabet[a >> 2];
        out[n++] = alphabet[((a & 3) << 4) | (b >> 4)];
        out[n++] = len > 1 ? alphabet[((b & 15) << 2) | (c >> 6)] : '=';
        out[n++] = len > 2 ? alphabet[c & 63] : '=';
        if (len <= 3)
            break;
        len -= 3;
        p += 3;
    }
    out[n] = '\0';
    return 0;
}

static int value(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    if (c == '=') return 64;
    return -1;
}

int base64_decode(const char *text, size_t len, unsigned char *out,
                  size_t capacity, size_t *written)
{
    if (!written || (!text && len))
        return -1;
    *written = 0;
    unsigned q[4];
    size_t used = 0, n = 0;
    int ended = 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)text[i];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
            continue;
        int v = value(c);
        if (ended || v < 0)
            return -1;
        q[used++] = (unsigned)v;
        if (used != 4)
            continue;

        /* Dấu '=' chỉ xuất hiện ở cuối nhóm cuối cùng. */
        if (q[0] == 64 || q[1] == 64 ||
            (q[2] == 64 && (q[3] != 64 || (q[1] & 15))) ||
            (q[2] != 64 && q[3] == 64 && (q[2] & 3)))
            return -1;

        size_t bytes = q[2] == 64 ? 1 : q[3] == 64 ? 2 : 3;
        if (out) {
            if (bytes > capacity - n)
                return -1;
            out[n] = (unsigned char)((q[0] << 2) | (q[1] >> 4));
            if (bytes > 1)
                out[n + 1] = (unsigned char)((q[1] << 4) | (q[2] >> 2));
            if (bytes > 2)
                out[n + 2] = (unsigned char)((q[2] << 6) | q[3]);
        }
        n += bytes;
        ended = bytes < 3;
        used = 0;
    }
    if (used)
        return -1;
    *written = n;
    return 0;
}
