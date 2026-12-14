#ifndef MAIL_BASE64_H
#define MAIL_BASE64_H

#include <stddef.h>

/* Trả về 0 khi thành công, -1 nếu dữ liệu sai hoặc bộ đệm quá nhỏ.
 * Chuỗi mã hóa không xuống dòng, cần 4 * ceil(len / 3) + 1 byte kể cả '\0'. */
int base64_encode(const void *data, size_t len, char *out, size_t capacity);

/* Bỏ qua khoảng trắng trong MIME. Dữ liệu giải mã là nhị phân, dài *written
 * byte. Truyền out = NULL để chỉ kiểm tra và tính dung lượng cần cấp. */
int base64_decode(const char *text, size_t len, unsigned char *out,
                  size_t capacity, size_t *written);

#endif
