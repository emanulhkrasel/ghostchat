/*
 * net.c  –  raw TCP socket plumbing
 * No TLS here; encryption is done at the crypto layer (libsodium).
 */

#define _POSIX_C_SOURCE 200112L
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include "ghostchat.h"

/* ─────────────────────────────────────────────
   gc_listen
   Bind to port, accept ONE peer, return connected fd.
   Returns -1 on error.
───────────────────────────────────────────── */
int gc_listen(uint16_t port)
{
    int listenfd, connfd;
    struct sockaddr_in addr;
    socklen_t addrlen = sizeof(addr);
    int opt = 1;

    listenfd = socket(AF_INET, SOCK_STREAM, 0);
    if (listenfd < 0) {
        perror("socket");
        return -1;
    }

    setsockopt(listenfd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(port);

    if (bind(listenfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(listenfd);
        return -1;
    }

    if (listen(listenfd, 1) < 0) {
        perror("listen");
        close(listenfd);
        return -1;
    }

    fprintf(stderr, "[*] listening on 0.0.0.0:%u ...\n", port);

    connfd = accept(listenfd, (struct sockaddr *)&addr, &addrlen);
    close(listenfd); /* stop accepting more peers */

    if (connfd < 0) {
        perror("accept");
        return -1;
    }

    char peer_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &addr.sin_addr, peer_ip, sizeof(peer_ip));
    fprintf(stderr, "[+] peer connected from %s\n", peer_ip);

    return connfd;
}

/* ─────────────────────────────────────────────
   gc_connect
   Connect to host:port, return connected fd.
   Returns -1 on error.
───────────────────────────────────────────── */
int gc_connect(const char *host, uint16_t port)
{
    int sockfd;
    struct addrinfo hints, *res, *rp;
    char port_str[8];

    snprintf(port_str, sizeof(port_str), "%u", port);

    memset(&hints, 0, sizeof(hints));
    hints.ai_family   = AF_UNSPEC;   /* IPv4 or IPv6 */
    hints.ai_socktype = SOCK_STREAM;

    int rc = getaddrinfo(host, port_str, &hints, &res);
    if (rc != 0) {
        fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(rc));
        return -1;
    }

    sockfd = -1;
    for (rp = res; rp != NULL; rp = rp->ai_next) {
        sockfd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sockfd < 0) continue;

        if (connect(sockfd, rp->ai_addr, rp->ai_addrlen) == 0)
            break; /* success */

        close(sockfd);
        sockfd = -1;
    }

    freeaddrinfo(res);

    if (sockfd < 0) {
        fprintf(stderr, "[-] could not connect to %s:%u\n", host, port);
        return -1;
    }

    fprintf(stderr, "[+] connected to %s:%u\n", host, port);
    return sockfd;
}
