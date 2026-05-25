/*
 * main.c  –  ghostchat entry point
 *
 * Usage:
 *   ghostchat listen  <port> [alias]
 *   ghostchat connect <host> <port> [alias]
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <sodium.h>
#include "ghostchat.h"

/* ─────────────────────────────────────────────
   GLOBAL SESSION PTR  –  for signal handler
───────────────────────────────────────────── */
static gc_session_t *g_sig_session = NULL;

/* ─────────────────────────────────────────────
   SIGINT / SIGTERM handler
   Wipe keys and exit cleanly on Ctrl+C
───────────────────────────────────────────── */
static void handle_signal(int sig)
{
    (void)sig;
    if (g_sig_session) {
        write(STDERR_FILENO, "\n[!] signal received. wiping keys...\n", 37);
        gc_wipe_session(g_sig_session);
        write(STDERR_FILENO, "[*] wiped. exiting.\n", 20);
    }
    _exit(0);
}

/* ─────────────────────────────────────────────
   usage
───────────────────────────────────────────── */
static void usage(const char *prog)
{
    fprintf(stderr,
        "\n"
        "  ghostchat v" GHOSTCHAT_VERSION " – encrypted terminal chat\n"
        "  XChaCha20-Poly1305 · X25519 · forward secrecy · RAM-only\n\n"
        "  usage:\n"
        "    %s listen  <port> [alias]         # wait for peer\n"
        "    %s connect <host> <port> [alias]  # connect to peer\n\n"
        "  examples:\n"
        "    %s listen 4444 alice\n"
        "    %s connect 192.168.1.10 4444 bob\n"
        "    %s connect myfriend.dyndns.org 4444\n\n"
        "  in-chat commands:\n"
        "    /fp    show session fingerprint (verify with peer)\n"
        "    /quit  wipe keys and exit\n"
        "    /help  show commands\n\n",
        prog, prog, prog, prog, prog);
}

/* ─────────────────────────────────────────────
   main
───────────────────────────────────────────── */
int main(int argc, char *argv[])
{
    /* ── init libsodium – REQUIRED before any crypto call ── */
    if (sodium_init() < 0) {
        fprintf(stderr, "[-] sodium_init() failed. libsodium not available.\n");
        return 1;
    }

    if (argc < 3) {
        usage(argv[0]);
        return 1;
    }

    const char *mode  = argv[1];
    const char *alias = NULL;
    int         port  = 0;
    int         sockfd;

    /* ── allocate session on heap, NOT stack (easier to wipe) ── */
    gc_session_t *session = sodium_malloc(sizeof(gc_session_t));
    if (!session) {
        fprintf(stderr, "[-] sodium_malloc failed.\n");
        return 1;
    }
    memset(session, 0, sizeof(gc_session_t));

    /* register for panic wipe */
    g_sig_session = session;
    signal(SIGINT,  handle_signal);
    signal(SIGTERM, handle_signal);
    signal(SIGHUP,  handle_signal);
    signal(SIGPIPE, SIG_IGN); /* handle broken pipe gracefully */

    /* ── parse mode ── */
    if (strcmp(mode, "listen") == 0) {
        if (argc < 3) { usage(argv[0]); goto cleanup; }
        port  = atoi(argv[2]);
        alias = (argc >= 4) ? argv[3] : "ghost";

        if (port <= 0 || port > 65535) {
            fprintf(stderr, "[-] invalid port: %s\n", argv[2]);
            goto cleanup;
        }

        session->is_server = 1;
        sockfd = gc_listen((uint16_t)port);

    } else if (strcmp(mode, "connect") == 0) {
        if (argc < 4) { usage(argv[0]); goto cleanup; }
        const char *host = argv[2];
        port  = atoi(argv[3]);
        alias = (argc >= 5) ? argv[4] : "ghost";

        if (port <= 0 || port > 65535) {
            fprintf(stderr, "[-] invalid port: %s\n", argv[3]);
            goto cleanup;
        }

        session->is_server = 0;
        sockfd = gc_connect(host, (uint16_t)port);

    } else {
        fprintf(stderr, "[-] unknown mode: %s\n", mode);
        usage(argv[0]);
        goto cleanup;
    }

    if (sockfd < 0) {
        fprintf(stderr, "[-] connection failed.\n");
        goto cleanup;
    }

    session->sockfd = sockfd;

    /* ── generate ephemeral keypair ── */
    fprintf(stderr, "[*] generating ephemeral keypair...\n");
    if (gc_keygen(session) != 0) {
        fprintf(stderr, "[-] keygen failed.\n");
        close(sockfd);
        goto cleanup;
    }

    /* ── perform handshake ── */
    fprintf(stderr, "[*] performing handshake...\n");
    if (gc_handshake(session) != 0) {
        fprintf(stderr, "[-] handshake failed.\n");
        close(sockfd);
        goto cleanup;
    }

    /* ── enter chat loop ── */
    gc_run_chat(session, alias);

    close(sockfd);

cleanup:
    gc_wipe_session(session);
    sodium_free(session);
    return 0;
}
