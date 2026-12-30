// SPDX-License-Identifier: GPL-3.0-or-later
// Loads real blocklist files with the firmware parser and probes domains.
// Usage: ./list_check list1.txt [list2.txt ...] -- domain1 domain2 ...
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "lumen_core.h"

static lumen_set_t set;
static unsigned long lines_ok;
static void cb(const char *l, size_t n, void *ctx)
{
    (void)ctx;
    char o[300];
    size_t r = lumen_parse_list_line(l, n, o, sizeof o);
    if (r && lumen_set_push(&set, lumen_hash64(o, r))) lines_ok++;
}

int main(int argc, char **argv)
{
    const size_t cap = 600000;
    lumen_set_init(&set, malloc(cap * 8), cap);
    int i = 1;
    for (; i < argc && strcmp(argv[i], "--"); i++) {
        FILE *f = fopen(argv[i], "rb");
        if (!f) { perror(argv[i]); continue; }
        lumen_linebuf_t lb; lumen_linebuf_init(&lb);
        char buf[4096]; size_t n; unsigned long before = lines_ok;
        while ((n = fread(buf, 1, sizeof buf, f)) > 0) lumen_linebuf_feed(&lb, buf, n, cb, NULL);
        lumen_linebuf_flush(&lb, cb, NULL);
        fclose(f);
        printf("%-40s %8lu domains\n", argv[i], lines_ok - before);
    }
    clock_t t = clock();
    lumen_set_finalize(&set);
    printf("unique hashes: %zu (%.1f MB), sort %.0f ms\n", set.count, set.count * 8 / 1e6,
           (clock() - t) * 1000.0 / CLOCKS_PER_SEC);
    lumen_policy_t p = {&set, NULL, NULL, true, true};
    for (i++; i < argc; i++) {
        lumen_decision_t d = lumen_decide(&p, argv[i], strlen(argv[i]));
        static const char *v[] = {"forward", "BLOCK", "NXDOMAIN", "safesearch", "local"};
        printf("  %-28s %s%s%s\n", argv[i], v[d.verdict], d.safesearch_target ? " -> " : "",
               d.safesearch_target ? d.safesearch_target : "");
    }
    return 0;
}
