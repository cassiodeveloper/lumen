// SPDX-License-Identifier: GPL-3.0-or-later
// The firmware's blocklist.c on Linux, over a flash and an internet that fail
// when told to: whatever goes wrong, a listed site stays blocked.
#include <stdio.h>
#include "../firmware/main/blocklist.c"

static int checks, fails;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

lumen_config_t g_cfg;
esp_err_t userlist_load(bool allow, char *buf, size_t size) { (void)allow; (void)size; buf[0] = 0; return ESP_OK; }

// ---- flash: writes only clear bits, like the real one
static uint8_t flash[64 * 4096];
static const esp_partition_t part = {sizeof(flash)};
static bool bad_read;      // reads of the list data fail
static int maps;           // open mappings
static int erased_mapped;  // erases done under a mapping somebody may be reading
const esp_partition_t *esp_partition_find_first(int t, int s, const char *l) { (void)t; (void)s; (void)l; return &part; }
esp_err_t esp_partition_read(const esp_partition_t *p, size_t at, void *out, size_t n)
{ (void)p; if (bad_read && at) return ESP_FAIL; memcpy(out, flash + at, n); return ESP_OK; }
esp_err_t esp_partition_write(const esp_partition_t *p, size_t at, const void *in, size_t n)
{ (void)p; for (size_t i = 0; i < n; i++) flash[at + i] &= ((const uint8_t *)in)[i]; return ESP_OK; }
esp_err_t esp_partition_erase_range(const esp_partition_t *p, size_t at, size_t n)
{ (void)p; if (maps) erased_mapped++; memset(flash + at, 0xFF, n); return ESP_OK; }
esp_err_t esp_partition_mmap(const esp_partition_t *p, size_t at, size_t n, int k, const void **out, esp_partition_mmap_handle_t *h)
{ (void)p; (void)n; (void)k; maps++; *h = 7; *out = flash + at; return ESP_OK; }
void esp_partition_munmap(esp_partition_mmap_handle_t h) { CHECK(h == 7); maps--; }

// ---- internet
struct fake_http { esp_http_client_config_t c; int status; };
static bool net_down;
static const char *page = "";
static const char *gone = "";  // addresses with this in them answer 404
static int asked_reserve;
static bool cut;                 // the connection drops before the end
static void (*during)(void);   // runs in the middle of a download
esp_http_client_handle_t esp_http_client_init(const esp_http_client_config_t *c)
{ struct fake_http *h = calloc(1, sizeof *h); h->c = *c; return h; }
esp_err_t esp_http_client_perform(esp_http_client_handle_t h)
{
    if (during) during();
    if (net_down) return ESP_FAIL;
    if (strstr(h->c.url, "reserve")) asked_reserve++;
    if (*gone && strstr(h->c.url, gone)) { h->status = 404; return ESP_OK; }
    h->status = 200;
    const char *body = strstr(h->c.url, "/b") ? "bee.example\n" : page;
    esp_http_client_event_t e = {HTTP_EVENT_ON_DATA, h, (void *)body, (int)strlen(body), h->c.user_data};
    return h->c.event_handler(&e);
}
int esp_http_client_get_status_code(esp_http_client_handle_t h) { return h->status; }
bool esp_http_client_is_complete_data_received(esp_http_client_handle_t h) { return h->status == 200 && !(cut && !strstr(h->c.url, "/b")); }
void esp_http_client_cleanup(esp_http_client_handle_t h) { free(h); }

static const char *reserve;     // second address of list 0
const char *config_list_reserve(int i) { return i == 0 ? reserve : NULL; }

static bool blocked(const char *n) { return blocklist_decide(n, strlen(n)).verdict == LUMEN_VERDICT_BLOCK; }
static void still_v1(void) { CHECK(blocked("one.example") && blocked("two.example")); }

int main(void)
{
    memset(flash, 0xFF, sizeof flash);
    strcpy(g_cfg.list_url[0], "https://list.example/a"); g_cfg.list_on[0] = true;
    blocklist_init();
    CHECK(!blocked("one.example"));
    page = "one.example\ntwo.example\n";
    CHECK(run_update() && maps == 0); still_v1();

    // a failed download goes back to the saved list
    during = still_v1; net_down = true;
    CHECK(!run_update() && s_info.kept && maps == 0); still_v1();

    // the download fails and so does reading the saved list back: the mapped
    // copy keeps answering, now and through the next tries
    bad_read = true;
    for (int i = 0; i < 3; i++) { CHECK(!run_update() && s_info.kept && maps == 1); still_v1(); }
    CHECK(erased_mapped == 0);

    // the flash reads again: back to normal
    bad_read = false;
    CHECK(!run_update() && maps == 0); still_v1();

    // the same trouble, solved by a good download
    bad_read = true; CHECK(!run_update() && maps == 1);
    net_down = false; page = "three.example\n";
    CHECK(run_update() && maps == 0 && erased_mapped == 0);
    during = NULL;
    CHECK(blocked("three.example") && !blocked("one.example"));
    bad_read = false;
    CHECK(store_load() && blocked("three.example"));   // and it is what a restart finds

    // two lists, one gone: the other one is refreshed and nothing that was
    // blocked is opened. The date stays, so a restart tries again soon.
    strcpy(g_cfg.list_url[1], "https://list.example/b"); g_cfg.list_on[1] = true;
    page = "one.example\n";
    CHECK(run_update() && blocked("one.example") && blocked("bee.example"));
    s_info.last_update = 1700000001; gone = "/b"; page = "two.example\n";
    CHECK(!run_update() && maps == 0);
    CHECK(blocked("two.example") && blocked("bee.example") && blocked("one.example"));
    CHECK(s_info.kept && s_info.list_ok[0] && !s_info.list_ok[1] && s_info.last_update == 1700000001);
    CHECK(s_info.hashes == 3 && s_info.list_count[1] == 1);
    CHECK(store_load() && s_public.count == 3 && s_info.last_update == 1700000001);   // after a restart too

    // no room for new and old together: the old list stays whole
    static char big[LUMEN_MAX_HASHES * 12];
    size_t at = 0;
    for (int i = 0; i < LUMEN_MAX_HASHES - 1; i++) at += (size_t)sprintf(big + at, "x%d.io\n", i);
    page = big;
    CHECK(!run_update() && s_info.kept && maps == 0 && s_public.count == 3);
    CHECK(blocked("bee.example") && blocked("one.example") && !blocked("x1.io"));

    // it comes back: old entries that left the lists are gone again
    gone = ""; page = "two.example\n";
    CHECK(run_update() && !s_info.kept && !blocked("one.example") && blocked("bee.example") && s_public.count == 2);

    // main address gone, the reserve answers
    reserve = "https://reserve.example/a"; asked_reserve = 0; page = "four.example\n";
    CHECK(run_update() && asked_reserve == 0);
    gone = "list.example/a";
    CHECK(run_update() && asked_reserve == 1 && blocked("four.example"));

    // a download cut in the middle of a name: half a name could block too much
    gone = ""; cut = true; page = "five.example\nsix.exam";
    CHECK(!run_update() && s_info.kept && blocked("four.example") && !blocked("six.exam"));

    printf("blocklist: %d/%d checks passed\n", checks - fails, checks);
    return fails ? 1 : 0;
}
