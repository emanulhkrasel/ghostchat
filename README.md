# 👻 ghostchat

**encrypted terminal chat. C. no servers. no logs. ram only.**

```
XChaCha20-Poly1305  ·  X25519 key exchange  ·  forward secrecy  ·  libsodium
```

---

## what it is

two terminals. direct TCP connection. every message encrypted before it leaves your machine.
close the window → session keys wiped from RAM via `sodium_memzero()`. nothing on disk. ever.

## how it differs from cmd-chat

| | cmd-chat | ghostchat |
|---|---|---|
| Language | Python | **C (C17)** |
| Crypto | Fernet (AES-128) | **XChaCha20-Poly1305** |
| Key exchange | SRP (password-based) | **X25519 ephemeral DH** |
| Forward secrecy | ❌ No | **✅ Yes** |
| RAM wipe | Best-effort | **`sodium_memzero()` guaranteed** |
| Architecture | Client-server relay | **True P2P (direct socket)** |
| Per-msg auth | HMAC-SHA256 | **Poly1305 (built-in AEAD)** |
| Dependencies | 10+ pip packages | **libsodium only** |

---

## install dependencies

### Linux (Debian / Ubuntu)
```bash
sudo apt update && sudo apt install gcc libsodium-dev make
```

### Linux (Arch)
```bash
sudo pacman -S gcc libsodium make
```

### Linux (Alpine / VPS minimal)
```bash
apk add gcc musl-dev libsodium-dev make
```

### macOS
```bash
brew install libsodium
```

### Android (Termux) ← mobile
```bash
pkg update && pkg install clang libsodium make
```

---

## build

```bash
git clone <repo>
cd ghostchat

# Linux / Termux:
make

# macOS:
make macos

# stripped release binary:
make release
```

output: `./ghostchat`

---

## usage

### person A – listen (waits for peer)
```bash
./ghostchat listen 4444 alice
```

### person B – connect
```bash
./ghostchat connect <PERSON_A_IP> 4444 bob
```

### over the internet
person A needs a **public IP** or port forwarded. options:
- run on a cheap VPS ($4/mo Hetzner/DigitalOcean) and SSH in from phone
- use your home IP if you've forwarded the port on your router
- use Tailscale/ZeroTier for a private overlay network

### same network (LAN / same WiFi)
```bash
# find your IP
ip addr | grep inet     # Linux
ifconfig | grep inet    # macOS / Termux

./ghostchat listen 4444
# other device:
./ghostchat connect 192.168.x.x 4444
```

---

## in-chat commands

| command | action |
|---|---|
| `/fp` | show session fingerprint – verify with peer out-of-band |
| `/quit` | wipe session keys and exit |
| `/help` | show commands |
| `Ctrl+C` | emergency wipe and exit |

---

## verify your peer (MITM protection)

after connecting, both terminals show a **session fingerprint** – a short hex string derived from both public keys XOR'd together. it's identical on both sides.

**call your peer and read it out loud. if they match → you're talking directly. if they don't → someone is in the middle.**

```
  session fingerprint: a3f9e2b1c7d40856
  verify this with your peer out-of-band.
```

---

## crypto details

```
key exchange:   X25519 ephemeral Diffie-Hellman (crypto_kx)
encryption:     XChaCha20-Poly1305 AEAD (crypto_secretstream)
key derivation: built into crypto_kx (BLAKE2b internally)
key wiping:     sodium_memzero() – compiler-resistant zero
session alloc:  sodium_malloc() – guard pages, mlock'd
forward secrecy: ephemeral keys wiped immediately after handshake
```

**XChaCha20-Poly1305** gives you:
- 256-bit symmetric encryption
- built-in authentication (tamper detection)
- 192-bit nonce (no nonce reuse risk)
- streaming (handles messages of any size)

---

## what it does NOT protect against

- **your IP address** – peer sees your IP. use Tor/VPN if needed
- **traffic analysis** – an observer can see when/how much you send
- **compromised endpoint** – if their machine is owned, game over
- **you running a malicious binary** – always compile from source yourself

---

## threat model

| threat | protected |
|---|---|
| passive traffic interception | ✅ |
| server reading your messages | ✅ (no server) |
| disk forensics | ✅ (RAM only) |
| message tampering | ✅ (Poly1305 auth) |
| replay attacks | ✅ (stream sequence) |
| forward secrecy | ✅ |
| IP exposure | ❌ |
| compromised device | ❌ |
| MITM (if fingerprint verified) | ✅ |
| MITM (fingerprint NOT verified) | ❌ |

---

## license

MIT – do what you want, own what happens.

---

*ghost out* 👻
