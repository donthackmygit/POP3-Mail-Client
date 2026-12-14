CC = gcc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Wpedantic
SOURCES = main.c ui/compose.c network/smtp_client.c network/smtp_io.c \
          email/mime_writer.c utils/base64.c

ifeq ($(TLS),1)
CPPFLAGS += -DSMTP_WITH_TLS
LDLIBS += -lssl -lcrypto
endif

ifeq ($(OS),Windows_NT)
TARGET = smtp_client.exe
LDLIBS += -lws2_32
else
TARGET = smtp_client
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
