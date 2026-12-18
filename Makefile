CC = gcc
VERSION := $(strip $(file <VERSION))
CPPFLAGS += -D_GNU_SOURCE -DTROJAN_VERSION='"$(VERSION)"'
CFLAGS += -Wall -Wextra -std=c99 -MMD -MP
LDLIBS += -lssl -lcrypto -lpthread
HARDEN_CFLAGS = -fPIE -fstack-protector-strong -Wformat=2 -Werror=format-security
HARDEN_LDFLAGS = -pie -Wl,-z,relro,-z,now,-z,noexecstack
MODE ?= release
ifeq ($(MODE),debug)
CFLAGS += -Og -g
else
CFLAGS += -O2
ifeq ($(filter -D_FORTIFY_SOURCE% -U_FORTIFY_SOURCE,$(CPPFLAGS) $(CFLAGS)),)
HARDEN_CFLAGS += -D_FORTIFY_SOURCE=2
endif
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
all: $(TARGET) trojan-ctl

$(TARGET) trojan-ctl: %: $(OBJDIR)/% FORCE
	cp -f $< $@

$(OBJDIR)/trojan-ctl: $(OBJDIR)/ctl.o
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) $< -o $@

$(OBJDIR)/trojan: $(OBJS) sources.txt
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) $(OBJS) -o $@ $(LDLIBS)

$(OBJDIR)/%.o: %.c Makefile VERSION
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) -c $< -o $@

-include $(OBJS:.o=.d) $(OBJDIR)/ctl.d

$(OBJDIR)/test-dns: $(OBJS) $(OBJDIR)/tests/mock_dns.o sources.txt
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) -Wl,--wrap=getaddrinfo $(OBJS) $(OBJDIR)/tests/mock_dns.o -o $@ $(LDLIBS)

$(OBJDIR)/test-tfo: $(OBJS) $(OBJDIR)/tests/mock_tfo.o sources.txt
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) -Wl,--wrap=setsockopt,--wrap=connect $(OBJS) $(OBJDIR)/tests/mock_tfo.o -o $@ $(LDLIBS)

test: all $(OBJDIR)/test-dns $(OBJDIR)/test-tfo
	./$(TARGET) -t -c client.json.example
	python3 -B tests/security.py ./$(TARGET)
	python3 -B tests/reload.py ./$(TARGET)
	python3 -B tests/control.py ./$(TARGET)
	python3 -B tests/ctl.py ./$(TARGET) ./trojan-ctl
	python3 -B tests/resumption.py ./$(TARGET)
	python3 -B tests/preconnect.py ./$(TARGET)
	python3 -B tests/tfo.py ./$(TARGET) $(OBJDIR)/test-tfo
	python3 tests/loopback.py ./$(TARGET)
	python3 tests/loopback.py ./$(TARGET) --udp
	python3 tests/loopback.py $(OBJDIR)/test-dns --dns

clean:
	rm -rf build/make-release build/make-debug build/make-release-* build/make-debug-*
	rm -f $(TARGET) trojan-ctl $(SRCS:.c=.o)

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
EXAMPLESDIR = $(PREFIX)/share/trojan/examples
LICENSEDIR = $(PREFIX)/share/licenses/trojan-c
UNITDIR = $(PREFIX)/lib/systemd/system
SYSUSERSDIR = $(PREFIX)/lib/sysusers.d
WITH_SYSTEMD ?= 0

install: all
	install -Dm755 $(TARGET) trojan-ctl -t "$(DESTDIR)$(BINDIR)"
	install -Dm644 client.json.example server.json.example -t "$(DESTDIR)$(EXAMPLESDIR)"
	install -Dm644 LICENSE THIRD_PARTY_NOTICES -t "$(DESTDIR)$(LICENSEDIR)"
ifeq ($(WITH_SYSTEMD),1)
	awk -v bindir='$(BINDIR)' '{gsub(/@BINDIR@/, bindir); print}' packaging/trojan-c@.service.in > $(OBJDIR)/trojan-c@.service
	install -Dm644 $(OBJDIR)/trojan-c@.service "$(DESTDIR)$(UNITDIR)/trojan-c@.service"
	install -Dm644 packaging/trojan-c.conf "$(DESTDIR)$(SYSUSERSDIR)/trojan-c.conf"
endif

uninstall:
	rm -f "$(DESTDIR)$(BINDIR)/$(TARGET)" "$(DESTDIR)$(BINDIR)/trojan-ctl"
	rm -f "$(DESTDIR)$(LICENSEDIR)/LICENSE" "$(DESTDIR)$(LICENSEDIR)/THIRD_PARTY_NOTICES"
	rm -f "$(DESTDIR)$(EXAMPLESDIR)/client.json.example" "$(DESTDIR)$(EXAMPLESDIR)/server.json.example"
ifeq ($(WITH_SYSTEMD),1)
	rm -f "$(DESTDIR)$(UNITDIR)/trojan-c@.service" "$(DESTDIR)$(SYSUSERSDIR)/trojan-c.conf"
endif

.PHONY: release test-install
release:
	python3 -B packaging/release.py $(RELEASE_ARGS)

test-install:
	python3 tests/install.py
