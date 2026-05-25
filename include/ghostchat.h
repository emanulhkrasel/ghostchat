#ifndef GHOSTCHAT_H
#define GHOSTCHAT_H

#include <stdint.h>
#include <stddef.h>
#include <sodium.h>

/* ─────────────────────────────────────────────
   VERSION
───────────────────────────────────────────── */
#define GHOSTCHAT_VERSION "1.0.0"

/* ─────────────────────────────────────────────
   CRYPTO CONSTANTS  (all sizes in bytes)
───────────────────────────────────────────── */
#define GC_PUBKEY_LEN    crypto_kx_PUBLICKEYBYTES   /* 32  */
#define GC_SECKEY_LEN    crypto_kx_SECRETKEYBYTES   /* 32  */
#define GC_SESKEY_LEN    crypto_secretstream_xchacha20poly1305_KEYBYTES /* 32 */
#define GC_HEADER_LEN    crypto_secretstream_xchacha20poly1305_HEADERBYTES /* 24 */
#define GC_TAG_LEN       crypto_secretstream_xchacha20poly1305_ABYTES  /* 17 */

#define GC_MAX_MSG       4096
#define GC_MAX_CIPHER    (GC_MAX_MSG + GC_TAG_LEN)
#define GC_FINGERPRINT_LEN 8   /* bytes shown as hex = 16 chars */

/* ─────────────────────────────────────────────
   SESSION  (lives entirely in RAM)
───────────────────────────────────────────── */
typedef struct {
    /* ephemeral keypair – wiped after handshake */
    uint8_t pk[GC_PUBKEY_LEN];
    uint8_t sk[GC_SECKEY_LEN];

    /* derived session keys */
    uint8_t tx_key[GC_SESKEY_LEN];   /* our send key  */
    uint8_t rx_key[GC_SESKEY_LEN];   /* our recv key  */

    /* stream states */
    crypto_secretstream_xchacha20poly1305_state tx_state;
    crypto_secretstream_xchacha20poly1305_state rx_state;

    /* peer's public key – for fingerprint display */
    uint8_t peer_pk[GC_PUBKEY_LEN];

    /* connection socket fd */
    int sockfd;

    /* role: 1 = server/listener, 0 = client/connector */
    int is_server;

    /* alive flag */
    volatile int alive;
} gc_session_t;

/* ─────────────────────────────────────────────
   FUNCTION PROTOTYPES
───────────────────────────────────────────── */

/* net.c */
int  gc_listen(uint16_t port);
int  gc_connect(const char *host, uint16_t port);

/* crypto.c */
int  gc_keygen(gc_session_t *s);
int  gc_handshake(gc_session_t *s);
int  gc_encrypt_send(gc_session_t *s, const uint8_t *msg, size_t msglen);
int  gc_recv_decrypt(gc_session_t *s, uint8_t *out, size_t *outlen);
void gc_wipe_session(gc_session_t *s);
void gc_fingerprint(const uint8_t *pk, char *out_hex); /* out: 17 bytes */

/* ui.c */
void gc_run_chat(gc_session_t *s, const char *alias);

#endif /* GHOSTCHAT_H */
