// SPDX-License-Identifier: GPL-3.0-or-later
// Runs the firmware's dns_server.c on Linux (via shims) for end-to-end tests.
#include <arpa/inet.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "lumen.h"

lumen_config_t g_cfg;
static lumen_set_t s_block;
static uint64_t s_buf[16];

uint32_t net_ipv4(void) { return inet_addr("127.0.0.1"); }

lumen_decision_t blocklist_decide(const char *name, size_t len)
{
    lumen_policy_t p = {&s_block, NULL, NULL, g_cfg.safesearch, g_cfg.block_bypass};
    return lumen_decide(&p, name, len);
}

// Stand-ins: the resolver link is plain DNS to the fake upstreams (UDP, then TCP
// when cut), and nobody is paired. The real ones run in test/qemu.
bool g_catholic;
struct doh { int unused; };
void doh_start(void) {}
void blocklist_get_info(blocklist_info_t *o) { memset(o, 0, sizeof *o); o->hashes = 2; }
doh_t *doh_new(void) { return calloc(1, sizeof(doh_t)); }
size_t doh_ask(doh_t *h, const uint8_t *q, size_t len, uint8_t *a, size_t size, bool may_open)
{
    (void)h; (void)may_open;
    for (int i = 0; i < LUMEN_MAX_UPSTREAMS && g_cfg.upstream[i][0]; i++) {
        struct sockaddr_in to = {.sin_family = AF_INET, .sin_port = htons(5300), .sin_addr.s_addr = inet_addr(g_cfg.upstream[i])};
        struct timeval tv = {.tv_sec = 1};
        int s = socket(AF_INET, SOCK_DGRAM, 0);
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        connect(s, (struct sockaddr *)&to, sizeof to);
        send(s, q, len, 0);
        ssize_t n = recv(s, a, size, 0);
        close(s);
        if (n >= 12 && (a[2] & 2)) {
            s = socket(AF_INET, SOCK_STREAM, 0);
            uint8_t l[2] = {(uint8_t)(len >> 8), (uint8_t)len};
            connect(s, (struct sockaddr *)&to, sizeof to);
            send(s, l, 2, 0); send(s, q, len, 0);
            recv(s, l, 2, MSG_WAITALL);
            n = (l[0] << 8) | l[1];
            n = (size_t)n > size ? 0 : recv(s, a, (size_t)n, MSG_WAITALL);
            close(s);
        }
        if (n >= 12) return (size_t)n;
    }
    return 0;
}
size_t pair_open(const uint8_t *in, size_t len, uint8_t *out, size_t n, seal_t *s)
{ (void)in; (void)len; (void)out; (void)n; (void)s; return 0; }
size_t pair_seal(const seal_t *s, const uint8_t *in, size_t len, uint8_t *out, size_t n)
{ (void)in; (void)len; (void)out; (void)n; (void)s; return 0; }

void pair_note_app(const seal_t *f, const uint8_t *s, size_t n) { (void)f; (void)s; (void)n; }

int main(void)
{
    strcpy(g_cfg.upstream[0], "127.0.0.2");
    strcpy(g_cfg.upstream[1], "127.0.0.3");
    g_cfg.safesearch = g_cfg.block_bypass = true;
    lumen_set_init(&s_block, s_buf, 16);
    const char *bad[] = {"pornhub.com", "xxx"};
    for (int i = 0; i < 2; i++) lumen_set_push(&s_block, lumen_hash64(bad[i], strlen(bad[i])));
    lumen_set_finalize(&s_block);
    dns_server_start();
    for (;;) pause();
}
