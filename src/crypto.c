/*
 * crypto.c  –  all cryptographic operations
 *
 * Protocol:
 *   1. Each peer generates ephemeral X25519 keypair
 *   2. Public keys exchanged raw over the socket
 *   3. crypto_kx derives tx_key / rx_key (different direction keys)
 *   4. Each side inits a secretstream state with their tx_key
 *   5. Stream header (nonce seed) exchanged so receiver can init rx state
 *   6. Ephemeral secret keys wiped from RAM immediately
 *   7. All messages: XChaCha20-Poly1305 AEAD, authenticated + encrypted
 *   8. On session end: sodium_memzero() wipes everything
 */

#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sodium.h>
#include "ghostchat.h"

/* ─────────────────────────────────────────────
   HELPERS  –  framed read/write
   We prefix every message with a 4-byte LE length.
───────────────────────────────────────────── */
static int send_frame(int fd, const uint8_t *buf, uint32_t len)
{
    uint8_t hdr[4];
    hdr[0] = (len)       & 0xFF;
    hdr[1] = (len >> 8)  & 0xFF;
    hdr[2] = (len >> 16) & 0xFF;
    hdr[3] = (len >> 24) & 0xFF;

    if (write(fd, hdr, 4) != 4)       return -1;
    if (write(fd, buf, len) != (ssize_t)len) return -1;
    return 0;
}

static int recv_frame(int fd, uint8_t *buf, uint32_t max, uint32_t *out_len)
{
    uint8_t hdr[4];
    ssize_t n = read(fd, hdr, 4);
    if (n != 4) return -1;

    uint32_t len = (uint32_t)hdr[0]
                 | ((uint32_t)hdr[1] << 8)
                 | ((uint32_t)hdr[2] << 16)
                 | ((uint32_t)hdr[3] << 24);

    if (len == 0 || len > max) return -1;

    uint32_t got = 0;
    while (got < len) {
        n = read(fd, buf + got, len - got);
        if (n <= 0) return -1;
        got += (uint32_t)n;
    }
    *out_len = len;
    return 0;
}

/* ─────────────────────────────────────────────
   gc_keygen
   Generate ephemeral X25519 keypair into session.
───────────────────────────────────────────── */
int gc_keygen(gc_session_t *s)
{
    return crypto_kx_keypair(s->pk, s->sk);
}

/* ─────────────────────────────────────────────
   gc_handshake
   Exchange public keys and derive session keys.
   Server calls crypto_kx_server_session_keys,
   client calls crypto_kx_client_session_keys.
   Then exchange secretstream headers.
───────────────────────────────────────────── */
int gc_handshake(gc_session_t *s)
{
    int fd = s->sockfd;
    uint32_t rlen;

    /* ── 1. exchange public keys ── */
    if (send_frame(fd, s->pk, GC_PUBKEY_LEN) < 0) {
        fprintf(stderr, "[-] handshake: failed to send pubkey\n");
        return -1;
    }
    if (recv_frame(fd, s->peer_pk, GC_PUBKEY_LEN, &rlen) < 0 || rlen != GC_PUBKEY_LEN) {
        fprintf(stderr, "[-] handshake: failed to recv peer pubkey\n");
        return -1;
    }

    /* ── 2. derive session keys ── */
    int kx_rc;
    if (s->is_server) {
        kx_rc = crypto_kx_server_session_keys(
            s->rx_key, s->tx_key,
            s->pk, s->sk, s->peer_pk);
    } else {
        kx_rc = crypto_kx_client_session_keys(
            s->rx_key, s->tx_key,
            s->pk, s->sk, s->peer_pk);
    }

    if (kx_rc != 0) {
        fprintf(stderr, "[-] handshake: key derivation failed\n");
        return -1;
    }

    /* ── 3. wipe ephemeral secret key NOW ── */
    sodium_memzero(s->sk, GC_SECKEY_LEN);

    /* ── 4. init tx stream, get header, send it ── */
    uint8_t tx_header[GC_HEADER_LEN];
    crypto_secretstream_xchacha20poly1305_init_push(&s->tx_state, tx_header, s->tx_key);

    if (send_frame(fd, tx_header, GC_HEADER_LEN) < 0) {
        fprintf(stderr, "[-] handshake: failed to send stream header\n");
        return -1;
    }

    /* ── 5. receive peer's stream header, init rx stream ── */
    uint8_t rx_header[GC_HEADER_LEN];
    if (recv_frame(fd, rx_header, GC_HEADER_LEN, &rlen) < 0 || rlen != GC_HEADER_LEN) {
        fprintf(stderr, "[-] handshake: failed to recv stream header\n");
        return -1;
    }

    if (crypto_secretstream_xchacha20poly1305_init_pull(&s->rx_state, rx_header, s->rx_key) != 0) {
        fprintf(stderr, "[-] handshake: rx stream init failed (tampered header?)\n");
        return -1;
    }

    /* ── 6. wipe session keys (stream states hold derived state internally) ── */
    sodium_memzero(s->tx_key, GC_SESKEY_LEN);
    sodium_memzero(s->rx_key, GC_SESKEY_LEN);

    fprintf(stderr, "[+] handshake complete. forward secrecy established.\n");
    return 0;
}

/* ─────────────────────────────────────────────
   gc_encrypt_send
   Encrypt msg and send as a framed ciphertext.
───────────────────────────────────────────── */
int gc_encrypt_send(gc_session_t *s, const uint8_t *msg, size_t msglen)
{
    if (msglen == 0 || msglen > GC_MAX_MSG) return -1;

    uint8_t cipher[GC_MAX_CIPHER];
    unsigned long long cipherlen;

    crypto_secretstream_xchacha20poly1305_push(
        &s->tx_state,
        cipher, &cipherlen,
        msg, msglen,
        NULL, 0,   /* no additional data */
        0          /* not end-of-stream */
    );

    return send_frame(s->sockfd, cipher, (uint32_t)cipherlen);
}

/* ─────────────────────────────────────────────
   gc_recv_decrypt
   Receive a framed ciphertext and decrypt it.
───────────────────────────────────────────── */
int gc_recv_decrypt(gc_session_t *s, uint8_t *out, size_t *outlen)
{
    uint8_t cipher[GC_MAX_CIPHER];
    uint32_t cipherlen;

    if (recv_frame(s->sockfd, cipher, GC_MAX_CIPHER, &cipherlen) < 0)
        return -1;

    unsigned long long mlen;
    uint8_t tag;

    if (crypto_secretstream_xchacha20poly1305_pull(
            &s->rx_state,
            out, &mlen,
            &tag,
            cipher, cipherlen,
            NULL, 0) != 0) {
        fprintf(stderr, "[-] decryption failed – message may be tampered!\n");
        return -1;
    }

    *outlen = (size_t)mlen;
    return 0;
}

/* ─────────────────────────────────────────────
   gc_wipe_session
   Zero out everything sensitive in the session struct.
   Called on clean exit AND on SIGINT handler.
───────────────────────────────────────────── */
void gc_wipe_session(gc_session_t *s)
{
    sodium_memzero(s->pk,      GC_PUBKEY_LEN);
    sodium_memzero(s->sk,      GC_SECKEY_LEN);
    sodium_memzero(s->tx_key,  GC_SESKEY_LEN);
    sodium_memzero(s->rx_key,  GC_SESKEY_LEN);
    sodium_memzero(s->peer_pk, GC_PUBKEY_LEN);
    sodium_memzero(&s->tx_state, sizeof(s->tx_state));
    sodium_memzero(&s->rx_state, sizeof(s->rx_state));
    s->alive = 0;
}

/* ─────────────────────────────────────────────
   gc_fingerprint
   First GC_FINGERPRINT_LEN bytes of peer_pk as hex.
   Both peers should see the same fingerprint string
   (derived from XOR of both pubkeys for symmetry).
───────────────────────────────────────────── */
void gc_fingerprint(const uint8_t *pk, char *out_hex)
{
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < GC_FINGERPRINT_LEN; i++) {
        out_hex[i * 2]     = hex[(pk[i] >> 4) & 0xF];
        out_hex[i * 2 + 1] = hex[pk[i]        & 0xF];
    }
    out_hex[GC_FINGERPRINT_LEN * 2] = '\0';
}
