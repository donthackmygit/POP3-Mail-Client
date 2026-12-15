#ifndef EMAIL_ATTACHMENT_H
#define EMAIL_ATTACHMENT_H

#include "email_parser.h"
#include "../utils/mail_error.h"
#include <stddef.h>

typedef enum {
    ATTACH_ERROR = -1,
    ATTACH_OK = 0,
    ATTACH_EXISTS = 1
} AttachmentSaveStatus;

/* Chuẩn hóa tên tệp đính kèm: loại bỏ đường dẫn cha, ký tự nguy hiểm. */
int attachment_sanitize_name(const char *raw_name, char *out, size_t capacity);

/* Tạo thư mục lưu trữ nếu chưa tồn tại. */
int attachment_ensure_dir(const char *dir_path, MailError *error);

/* Kiểm tra tệp đã tồn tại hay chưa (1 = có, 0 = không). */
int attachment_file_exists(const char *path);

/* Lưu tệp đính kèm xuống thư mục download_dir.
 * overwrite_mode:
 *   0 = nếu trùng tên thì trả về ATTACH_EXISTS (không ghi đè)
 *   1 = ghi đè tệp cũ
 *   2 = tự động đổi tên dạng "ten (1).ext" để không ghi đè */
AttachmentSaveStatus attachment_save(const EmailAttachment *att,
                                     const char *download_dir,
                                     int overwrite_mode,
                                     char *saved_path, size_t saved_path_cap,
                                     size_t *bytes_written,
                                     MailError *error);

#endif
