CC = gcc
SOURCES = main.c ui/compose.c network/pop3_client.c network/smtp_client.c \
          network/smtp_io.c email/email_parser.c email/attachment.c \
          email/mime_writer.c utils/base64.c

ifeq ($(OS),Windows_NT)
CFLAGS ?= -std=gnu11 -D__USE_MINGW_ANSI_STDIO=1 -O2 -Wall -Wextra
TARGET = mail_client.exe
LDLIBS += -lws2_32
else
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Wpedantic
TARGET = mail_client
endif

ifeq ($(TLS),1)
CPPFLAGS += -DSMTP_WITH_TLS
LDLIBS += -lssl -lcrypto
endif

.PHONY: all clean
all:
	$(CC) $(CPPFLAGS) $(CFLAGS) $(SOURCES) -o $(TARGET) $(LDFLAGS) $(LDLIBS)

clean:
ifeq ($(OS),Windows_NT)
	if exist $(TARGET) del /Q $(TARGET)
else
	rm -f $(TARGET)
endif
