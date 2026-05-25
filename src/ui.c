/*
 * ui.c  –  terminal chat interface
 *
 * Two POSIX threads:
 *   recv_thread  – blocks on gc_recv_decrypt, prints incoming messages
 *   main thread  – reads stdin, calls gc_encrypt_send
 *
 * Layout (no ncurses dependency – pure ANSI escape codes):
 *   Incoming messages printed above
 *   Input prompt always at bottom
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <signal.h>
#include <time.h>
#include "ghostchat.h"

/* ─────────────────────────────────────────────
   ANSI ESCAPE HELPERS
───────────────────────────────────────────── */
#define ANSI_RESET      "\x1b[0m"
#define ANSI_BOLD       "\x1b[1m"
#define ANSI_DIM        "\x1b[2m"
#define ANSI_RED        "\x1b[31m"
#define ANSI_GREEN      "\x1b[32m"
#define ANSI_YELLOW     "\x1b[33m"
#define ANSI_CYAN       "\x1b[36m"
#define ANSI_WHITE      "\x1b[37m"
#define ANSI_GRAY       "\x1b[90m"
#define ANSI_BG_BLACK   "\x1b[40m"

#define CLEAR_LINE      "\x1b[2K\r"
#define CURSOR_UP(n)    "\x1b[" #n "A"

/* ─────────────────────────────────────────────
   GLOBALS (thread-shared)
───────────────────────────────────────────── */
static gc_session_t *g_session = NULL;
static char          g_alias[64];
static pthread_mutex_t g_print_mutex = PTHREAD_MUTEX_INITIALIZER;

/* ─────────────────────────────────────────────
   timestamp  –  HH:MM:SS
───────────────────────────────────────────── */
static void get_timestamp(char *buf, size_t sz)
{
    time_t t = time(NULL);
    struct tm *tm = localtime(&t);
    strftime(buf, sz, "%H:%M:%S", tm);
}

/* ─────────────────────────────────────────────
   print_banner
───────────────────────────────────────────── */
static void print_banner(const char *fingerprint)
{
    printf("\x1b[2J\x1b[H"); /* clear screen */
    printf(ANSI_BOLD ANSI_GREEN);
    printf("  ██████╗ ██╗  ██╗ ██████╗ ███████╗████████╗\n");
    printf(" ██╔════╝ ██║  ██║██╔═══██╗██╔════╝╚══██╔══╝\n");
    printf(" ██║  ███╗███████║██║   ██║███████╗   ██║   \n");
    printf(" ██║   ██║██╔══██║██║   ██║╚════██║   ██║   \n");
    printf(" ╚██████╔╝██║  ██║╚██████╔╝███████║   ██║   \n");
    printf("  ╚═════╝ ╚═╝  ╚═╝ ╚═════╝ ╚══════╝   ╚═╝  \n");
    printf(ANSI_RESET);
    printf(ANSI_DIM " ─────────────────────────────────────────────\n" ANSI_RESET);
    printf(ANSI_CYAN "  session fingerprint: " ANSI_BOLD "%s" ANSI_RESET "\n", fingerprint);
    printf(ANSI_GRAY "  verify this with your peer out-of-band.\n" ANSI_RESET);
    printf(ANSI_GRAY "  XChaCha20-Poly1305 · X25519 · forward secrecy\n" ANSI_RESET);
    printf(ANSI_DIM " ─────────────────────────────────────────────\n" ANSI_RESET);
    printf(ANSI_GRAY "  type /quit or press Ctrl+C to exit & wipe\n\n" ANSI_RESET);
    fflush(stdout);
}

/* ─────────────────────────────────────────────
   print_incoming  –  called from recv_thread
───────────────────────────────────────────── */
static void print_incoming(const char *msg)
{
    char ts[16];
    get_timestamp(ts, sizeof(ts));

    pthread_mutex_lock(&g_print_mutex);
    printf(CLEAR_LINE); /* wipe the input prompt line */
    printf(ANSI_GRAY "[%s] " ANSI_RESET ANSI_CYAN "peer" ANSI_RESET ": %s\n", ts, msg);
    printf(ANSI_GREEN ANSI_BOLD "you" ANSI_RESET "> "); /* redraw prompt */
    fflush(stdout);
    pthread_mutex_unlock(&g_print_mutex);
}

/* ─────────────────────────────────────────────
   print_outgoing  –  echo own message
───────────────────────────────────────────── */
static void print_outgoing(const char *msg)
{
    char ts[16];
    get_timestamp(ts, sizeof(ts));

    pthread_mutex_lock(&g_print_mutex);
    /* move up one line to overwrite the input we just typed */
    printf(CLEAR_LINE);
    printf(ANSI_GRAY "[%s] " ANSI_RESET ANSI_GREEN ANSI_BOLD "%s" ANSI_RESET ": %s\n",
           ts, g_alias, msg);
    printf(ANSI_GREEN ANSI_BOLD "you" ANSI_RESET "> ");
    fflush(stdout);
    pthread_mutex_unlock(&g_print_mutex);
}

/* ─────────────────────────────────────────────
   recv_thread  –  background receive loop
───────────────────────────────────────────── */
static void *recv_thread(void *arg)
{
    gc_session_t *s = (gc_session_t *)arg;
    uint8_t buf[GC_MAX_MSG + 1];
    size_t  msglen;

    while (s->alive) {
        msglen = 0;
        if (gc_recv_decrypt(s, buf, &msglen) < 0) {
            if (s->alive) {
                pthread_mutex_lock(&g_print_mutex);
                printf("\n" ANSI_RED "[!] peer disconnected or connection error.\n" ANSI_RESET);
                fflush(stdout);
                pthread_mutex_unlock(&g_print_mutex);
                s->alive = 0;
            }
            break;
        }
        buf[msglen] = '\0';

        /* check for peer disconnect signal */
        if (msglen == 5 && memcmp(buf, "/quit", 5) == 0) {
            pthread_mutex_lock(&g_print_mutex);
            printf("\n" ANSI_YELLOW "[!] peer ended the session.\n" ANSI_RESET);
            fflush(stdout);
            pthread_mutex_unlock(&g_print_mutex);
            s->alive = 0;
            break;
        }

        print_incoming((char *)buf);
    }

    return NULL;
}

/* ─────────────────────────────────────────────
   gc_run_chat  –  main chat loop
───────────────────────────────────────────── */
void gc_run_chat(gc_session_t *s, const char *alias)
{
    g_session = s;
    strncpy(g_alias, alias ? alias : "ghost", sizeof(g_alias) - 1);

    /* build fingerprint: XOR peer_pk into our pk for symmetric display */
    uint8_t fp_bytes[GC_PUBKEY_LEN];
    for (int i = 0; i < GC_PUBKEY_LEN; i++)
        fp_bytes[i] = s->pk[i] ^ s->peer_pk[i];

    char fingerprint[GC_FINGERPRINT_LEN * 2 + 1];
    gc_fingerprint(fp_bytes, fingerprint);

    print_banner(fingerprint);

    s->alive = 1;

    /* start receive thread */
    pthread_t tid;
    pthread_create(&tid, NULL, recv_thread, s);
    pthread_detach(tid);

    /* ── send loop ── */
    char line[GC_MAX_MSG];

    printf(ANSI_GREEN ANSI_BOLD "you" ANSI_RESET "> ");
    fflush(stdout);

    while (s->alive) {
        if (!fgets(line, sizeof(line), stdin)) break;

        /* strip newline */
        size_t len = strlen(line);
        while (len > 0 && (line[len-1] == '\n' || line[len-1] == '\r'))
            line[--len] = '\0';

        if (len == 0) {
            printf(ANSI_GREEN ANSI_BOLD "you" ANSI_RESET "> ");
            fflush(stdout);
            continue;
        }

        /* local commands */
        if (strcmp(line, "/quit") == 0) {
            gc_encrypt_send(s, (uint8_t *)"/quit", 5);
            s->alive = 0;
            break;
        }

        if (strcmp(line, "/fp") == 0) {
            pthread_mutex_lock(&g_print_mutex);
            printf(ANSI_CYAN "  fingerprint: %s\n" ANSI_RESET, fingerprint);
            printf(ANSI_GREEN ANSI_BOLD "you" ANSI_RESET "> ");
            fflush(stdout);
            pthread_mutex_unlock(&g_print_mutex);
            continue;
        }

        if (strcmp(line, "/help") == 0) {
            pthread_mutex_lock(&g_print_mutex);
            printf(ANSI_GRAY
                   "  /fp    – show session fingerprint\n"
                   "  /quit  – wipe & exit\n"
                   "  /help  – this message\n"
                   ANSI_RESET);
            printf(ANSI_GREEN ANSI_BOLD "you" ANSI_RESET "> ");
            fflush(stdout);
            pthread_mutex_unlock(&g_print_mutex);
            continue;
        }

        /* encrypt and send */
        if (gc_encrypt_send(s, (uint8_t *)line, len) < 0) {
            printf(ANSI_RED "[!] send failed.\n" ANSI_RESET);
            s->alive = 0;
            break;
        }

        print_outgoing(line);

        /* wipe line from stack */
        sodium_memzero(line, len);

        printf(ANSI_GREEN ANSI_BOLD "you" ANSI_RESET "> ");
        fflush(stdout);
    }

    printf("\n" ANSI_YELLOW "[*] wiping session keys from RAM..." ANSI_RESET);
    gc_wipe_session(s);
    printf(ANSI_GREEN " done.\n" ANSI_RESET);
    printf(ANSI_DIM "[*] no trace remains. ghost out.\n\n" ANSI_RESET);
}
