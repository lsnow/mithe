CC = gcc
CPPFLAGS += -D_GNU_SOURCE
CFLAGS += -Wall -Wextra -std=c99 -MMD -MP
LDLIBS += -lssl -lcrypto -lpthread
MODE ?= release
ifeq ($(MODE),debug)
CFLAGS += -Og -g
else
CFLAGS += -O2
endif
ifneq ($(SANITIZE),)
CFLAGS += -fsanitize=$(SANITIZE) -fno-omit-frame-pointer -g
LDFLAGS += -fsanitize=$(SANITIZE)
endif

OBJDIR = build/make-$(MODE)$(if $(SANITIZE),-$(SANITIZE))
SRCS := $(file <sources.txt)
OBJS := $(addprefix $(OBJDIR)/,$(SRCS:.c=.o))
TARGET = trojan

.PHONY: all clean test install uninstall FORCE
all: $(TARGET)

$(TARGET): $(OBJDIR)/trojan FORCE
	cp -f $< $@

$(OBJDIR)/trojan: $(OBJS) sources.txt
	$(CC) $(LDFLAGS) $(OBJS) -o $@ $(LDLIBS)

$(OBJDIR)/%.o: %.c Makefile
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

-include $(OBJS:.o=.d)

$(OBJDIR)/test-dns: $(OBJS) $(OBJDIR)/tests/mock_dns.o sources.txt
	$(CC) $(LDFLAGS) -Wl,--wrap=getaddrinfo $(OBJS) $(OBJDIR)/tests/mock_dns.o -o $@ $(LDLIBS)

test: $(TARGET) $(OBJDIR)/test-dns
	./$(TARGET) -t -c client.json.example
	python3 -B tests/security.py ./$(TARGET)
	python3 tests/loopback.py ./$(TARGET)
	python3 tests/loopback.py ./$(TARGET) --udp
	python3 tests/loopback.py $(OBJDIR)/test-dns --dns

clean:
	rm -rf build/make-release build/make-debug build/make-release-* build/make-debug-*
	rm -f $(TARGET) $(SRCS:.c=.o)

PREFIX ?= /usr/local
BINDIR = $(PREFIX)/bin
install: $(TARGET)
	install -d $(DESTDIR)$(BINDIR)
	install -m 755 $(TARGET) $(DESTDIR)$(BINDIR)

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/$(TARGET)
