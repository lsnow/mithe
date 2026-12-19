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

WITH_WEB ?= 1
PROGRAMS = $(TARGET) trojan-ctl $(if $(filter 1,$(WITH_WEB)),trojan-web)
.PHONY: all clean test test-web install uninstall FORCE
all: $(PROGRAMS)

$(TARGET) trojan-ctl trojan-web: %: $(OBJDIR)/% FORCE
	cp -f $< $@

$(OBJDIR)/trojan-ctl: $(OBJDIR)/ctl.o $(OBJDIR)/control_client.o
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) $^ -o $@

$(OBJDIR)/web_assets.h: web/embed.py web/index.html web/style.css web/app.js
	@mkdir -p $(@D)
	python3 $< $@ $(filter-out $<,$^)

$(OBJDIR)/web.o: $(OBJDIR)/web_assets.h
$(OBJDIR)/web.o: private CPPFLAGS += -I$(OBJDIR) $(shell pkg-config --cflags libmicrohttpd libcrypto)
$(OBJDIR)/trojan-web: $(OBJDIR)/web.o $(OBJDIR)/web_auth.o $(OBJDIR)/control_client.o
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) $^ -o $@ $(shell pkg-config --libs libmicrohttpd libcrypto) -pthread

test-web: $(TARGET) trojan-web
	python3 -B tests/web.py ./$(TARGET) ./trojan-web
	python3 -B tests/web_login.py ./$(TARGET) ./trojan-web

$(OBJDIR)/trojan: $(OBJS) sources.txt
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) $(OBJS) -o $@ $(LDLIBS)

$(OBJDIR)/%.o: %.c Makefile VERSION
	@mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) $(HARDEN_CFLAGS) -c $< -o $@

-include $(OBJS:.o=.d) $(OBJDIR)/ctl.d $(OBJDIR)/control_client.d $(OBJDIR)/web.d $(OBJDIR)/web_auth.d

-include $(OBJDIR)/mux_frame.d $(OBJDIR)/tests/mux_frame.d
-include $(OBJDIR)/mux_stream.d $(OBJDIR)/tests/mux_stream.d
-include $(OBJDIR)/mux_endpoint.d $(OBJDIR)/mux_server.d $(OBJDIR)/mux_transport.d $(OBJDIR)/tests/mux_transport.d

-include $(OBJDIR)/tests/mux_profile.d
MUX_TEST_OBJS = $(addprefix $(OBJDIR)/,mux_frame.o mux_stream.o mux_transport.o mux_endpoint.o mux_server.o)
$(OBJDIR)/tests/mux_transport.o $(OBJDIR)/tests/mux_profile.o: private CPPFLAGS += -I.
$(OBJDIR)/test-mux-profile: $(OBJS) $(MUX_TEST_OBJS) $(OBJDIR)/tests/mux_profile.o sources.txt
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) -Wl,--wrap=epoll_loop_run,--wrap=epoll_wait,--wrap=malloc,--wrap=calloc,--wrap=free,--wrap=send,--wrap=recv,--wrap=SSL_read,--wrap=SSL_write,--wrap=mux_frame_encode $(filter %.o,$^) -o $@ $(LDLIBS)

$(OBJDIR)/test-mux-transport: $(OBJS) $(MUX_TEST_OBJS) $(OBJDIR)/tests/mux_transport.o $(OBJDIR)/tests/mock_dns.o sources.txt
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) -Wl,--wrap=epoll_loop_run,--wrap=getaddrinfo,--wrap=connect,--wrap=epoll_ctl,--wrap=pthread_create,--wrap=pthread_join $(filter %.o,$^) -o $@ $(LDLIBS)

$(OBJDIR)/tests/mux_frame.o $(OBJDIR)/tests/mux_stream.o: private CPPFLAGS += -I.
$(OBJDIR)/test-mux-stream: $(OBJDIR)/mux.o $(OBJDIR)/mux_frame.o $(OBJDIR)/mux_stream.o $(OBJDIR)/tests/mux_stream.o
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) -Wl,--wrap=malloc,--wrap=calloc $^ -o $@

$(OBJDIR)/test-mux-frame: $(OBJDIR)/mux_frame.o $(OBJDIR)/tests/mux_frame.o
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) $^ -o $@

$(OBJDIR)/test-dns: $(OBJS) $(OBJDIR)/tests/mock_dns.o sources.txt
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) -Wl,--wrap=getaddrinfo,--wrap=connect,--wrap=epoll_ctl,--wrap=pthread_create,--wrap=pthread_join $(OBJS) $(OBJDIR)/tests/mock_dns.o -o $@ $(LDLIBS)

$(OBJDIR)/test-tfo: $(OBJS) $(OBJDIR)/tests/mock_tfo.o sources.txt
	$(CC) $(LDFLAGS) $(HARDEN_LDFLAGS) -Wl,--wrap=setsockopt,--wrap=connect $(OBJS) $(OBJDIR)/tests/mock_tfo.o -o $@ $(LDLIBS)

test: all $(OBJDIR)/test-mux-frame $(OBJDIR)/test-mux-stream $(OBJDIR)/test-mux-transport $(OBJDIR)/test-dns $(OBJDIR)/test-tfo $(if $(filter 1,$(WITH_WEB)),test-web)
	$(OBJDIR)/test-mux-frame
	$(OBJDIR)/test-mux-stream
	./$(TARGET) -t -c client.json.example
	python3 -B tests/security.py ./$(TARGET)
	python3 -B tests/mux_config.py ./$(TARGET)
	python3 -B tests/mux_transport.py $(OBJDIR)/test-mux-transport
	python3 -B tests/mux_client.py $(OBJDIR)/test-mux-transport
	python3 -B tests/mux_server.py $(OBJDIR)/test-mux-transport
	python3 -B tests/mux_flow.py $(OBJDIR)/test-mux-transport
	python3 -B tests/mux_recovery.py $(OBJDIR)/test-mux-transport
	python3 -B tests/tls_policy.py ./$(TARGET)
	python3 -B tests/chain.py ./$(TARGET)
	python3 -B tests/reload.py ./$(TARGET)
	python3 -B tests/control.py ./$(TARGET)
	python3 -B tests/ctl.py ./$(TARGET) ./trojan-ctl
	python3 -B tests/resumption.py ./$(TARGET)
	python3 -B tests/preconnect.py ./$(TARGET)
	python3 -B tests/tfo.py ./$(TARGET) $(OBJDIR)/test-tfo
	python3 tests/loopback.py ./$(TARGET)
	python3 tests/loopback.py ./$(TARGET) --udp
	python3 tests/loopback.py $(OBJDIR)/test-dns --dns
	python3 -B tests/dns_merge.py $(OBJDIR)/test-dns
	python3 -B tests/dns_cache.py $(OBJDIR)/test-dns
	python3 -B tests/dns_workers.py $(OBJDIR)/test-dns
	python3 -B tests/dial_timeout.py $(OBJDIR)/test-dns
	python3 -B tests/happy_eyeballs.py $(OBJDIR)/test-dns
	python3 -B tests/dial_metrics.py $(OBJDIR)/test-dns ./trojan-ctl

clean:
	rm -rf build/make-release build/make-debug build/make-release-* build/make-debug-*
	rm -f $(TARGET) trojan-ctl trojan-web $(SRCS:.c=.o)

PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin
EXAMPLESDIR = $(PREFIX)/share/trojan/examples
LICENSEDIR = $(PREFIX)/share/licenses/trojan-c
UNITDIR = $(PREFIX)/lib/systemd/system
SYSUSERSDIR = $(PREFIX)/lib/sysusers.d
WITH_SYSTEMD ?= 1

install: all
	install -Dm755 $(PROGRAMS) -t "$(DESTDIR)$(BINDIR)"
	install -Dm644 client.json.example server.json.example -t "$(DESTDIR)$(EXAMPLESDIR)"
	install -Dm644 LICENSE THIRD_PARTY_NOTICES -t "$(DESTDIR)$(LICENSEDIR)"
ifeq ($(WITH_SYSTEMD),1)
	awk -v bindir='$(BINDIR)' '{gsub(/@BINDIR@/, bindir); print}' systemd/trojan-c@.service.in > $(OBJDIR)/trojan-c@.service
	install -Dm644 $(OBJDIR)/trojan-c@.service "$(DESTDIR)$(UNITDIR)/trojan-c@.service"
	install -Dm644 systemd/trojan-c.conf "$(DESTDIR)$(SYSUSERSDIR)/trojan-c.conf"
endif

uninstall:
	rm -f $(foreach p,$(PROGRAMS),"$(DESTDIR)$(BINDIR)/$(p)")
	rm -f "$(DESTDIR)$(LICENSEDIR)/LICENSE" "$(DESTDIR)$(LICENSEDIR)/THIRD_PARTY_NOTICES"
	rm -f "$(DESTDIR)$(EXAMPLESDIR)/client.json.example" "$(DESTDIR)$(EXAMPLESDIR)/server.json.example"
ifeq ($(WITH_SYSTEMD),1)
	rm -f "$(DESTDIR)$(UNITDIR)/trojan-c@.service" "$(DESTDIR)$(SYSUSERSDIR)/trojan-c.conf"
endif

.PHONY: test-install
test-install:
	WITH_WEB=$(WITH_WEB) python3 tests/install.py
