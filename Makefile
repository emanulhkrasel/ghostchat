# ghostchat Makefile
# Targets: linux, macos, termux (android), clean

CC      = gcc
CFLAGS  = -std=c17 -Wall -Wextra -O2 -Iinclude
LDFLAGS = -lsodium -lpthread

# hardening flags (strip debug symbols, stack protection)
HARDFLAGS = -fstack-protector-strong -D_FORTIFY_SOURCE=2 -pie -fPIE

SRCS    = src/main.c src/net.c src/crypto.c src/ui.c
TARGET  = ghostchat

# ── default (Linux / Termux) ──────────────────
all: $(TARGET)

$(TARGET): $(SRCS)
	$(CC) $(CFLAGS) $(HARDFLAGS) -o $@ $^ $(LDFLAGS)
	@echo ""
	@echo "  [+] built: ./ghostchat"
	@echo "  usage:"
	@echo "    ./ghostchat listen 4444 alice"
	@echo "    ./ghostchat connect <IP> 4444 bob"
	@echo ""

# ── macOS (brew libsodium) ────────────────────
macos:
	$(CC) $(CFLAGS) -I/opt/homebrew/include -o $(TARGET) $(SRCS) \
	    -L/opt/homebrew/lib $(LDFLAGS)

# ── Termux (Android) ─────────────────────────
termux:
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)

# ── debug build ───────────────────────────────
debug:
	$(CC) $(CFLAGS) -g -DDEBUG -o $(TARGET)_debug $(SRCS) $(LDFLAGS)

# ── strip binary (smaller / harder to reverse) ─
release: all
	strip $(TARGET)
	@echo "  [+] stripped binary ready"

clean:
	rm -f $(TARGET) $(TARGET)_debug

.PHONY: all macos termux debug release clean
