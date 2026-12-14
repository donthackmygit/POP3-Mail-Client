#ifndef MAIL_ERROR_H
#define MAIL_ERROR_H

#include <stdarg.h>
#include <stdio.h>

typedef struct {
    char text[512];
} MailError;

static inline int mail_fail(MailError *error, const char *format, ...)
{
    va_list args;
    va_start(args, format);
    vsnprintf(error->text, sizeof error->text, format, args);
    va_end(args);
    return -1;
}

static inline void mail_clear_secret(void *data, size_t size)
{
    volatile unsigned char *p = data;
    while (size--)
        *p++ = 0;
}

#endif
