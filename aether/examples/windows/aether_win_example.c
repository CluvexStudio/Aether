/*
 * Minimal Windows C99 example for embedding Aether SDK v2 (aether.dll).
 * Demonstrates dynamic loading via LoadLibraryExW (safe DLL search order),
 * schema validation, multi-instance lifecycle, push event callbacks, and clean shutdown.
 *
 * Build (MSVC):   cl /W4 /WX /I ..\..\include aether_win_example.c
 * Build (MinGW):  gcc -std=c99 -Wall -Wextra -Werror -I..\..\include aether_win_example.c -o aether_win_example.exe
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "aether.h"

typedef uint32_t (*fn_schema_t)(void);
typedef void (*fn_free_t)(char *);
typedef char *(*fn_ver_t)(void);
typedef char *(*fn_validate_t)(const char *);
typedef char *(*fn_new_t)(const char *);
typedef char *(*fn_set_event_t)(uint64_t, aether_event_cb, void *);
typedef char *(*fn_start_t)(uint64_t);
typedef char *(*fn_stop_t)(uint64_t);
typedef char *(*fn_stats_t)(uint64_t);
typedef char *(*fn_inst_free_t)(uint64_t);

static volatile LONG g_event_count = 0;

static void on_event(void *user_data, const char *event_json) {
    (void)user_data;
    InterlockedIncrement(&g_event_count);
    printf("[event] %s\n", event_json ? event_json : "(null)");
}

static uint64_t parse_u64_field(const char *json, const char *key) {
    const char *p = json ? strstr(json, key) : NULL;
    if (!p) return 0;
    p += strlen(key);
    while (*p == ' ' || *p == ':' || *p == '"') p++;
    return _strtoui64(p, NULL, 10);
}

int main(int argc, char **argv) {
    const char *dll_path = argc > 1 ? argv[1] : "aether.dll";
    int wlen = MultiByteToWideChar(CP_UTF8, 0, dll_path, -1, NULL, 0);
    if (wlen <= 0) {
        fprintf(stderr, "invalid dll path\n");
        return 1;
    }
    wchar_t *wpath = (wchar_t *)calloc((size_t)wlen, sizeof(wchar_t));
    if (!wpath) return 1;
    MultiByteToWideChar(CP_UTF8, 0, dll_path, -1, wpath, wlen);

    HMODULE mod = LoadLibraryExW(
        wpath,
        NULL,
        LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32
    );
    free(wpath);
    if (!mod) {
        fprintf(stderr, "LoadLibraryExW(%s) failed: %lu\n", dll_path, (unsigned long)GetLastError());
        return 1;
    }

    fn_schema_t fn_schema = (fn_schema_t)(void *)GetProcAddress(mod, "aether_schema_version");
    fn_free_t fn_free = (fn_free_t)(void *)GetProcAddress(mod, "aether_string_free");
    fn_ver_t fn_ver = (fn_ver_t)(void *)GetProcAddress(mod, "aether_version");
    fn_validate_t fn_val = (fn_validate_t)(void *)GetProcAddress(mod, "aether_config_validate");
    fn_new_t fn_new = (fn_new_t)(void *)GetProcAddress(mod, "aether_instance_new");
    fn_set_event_t fn_ev = (fn_set_event_t)(void *)GetProcAddress(mod, "aether_instance_set_event_cb");
    fn_start_t fn_start = (fn_start_t)(void *)GetProcAddress(mod, "aether_instance_start");
    fn_stop_t fn_stop = (fn_stop_t)(void *)GetProcAddress(mod, "aether_instance_stop");
    fn_stats_t fn_stats = (fn_stats_t)(void *)GetProcAddress(mod, "aether_instance_stats");
    fn_inst_free_t fn_inst_free = (fn_inst_free_t)(void *)GetProcAddress(mod, "aether_instance_free");

    if (!fn_schema || !fn_free || !fn_ver || !fn_val || !fn_new ||
        !fn_ev || !fn_start || !fn_stop || !fn_stats || !fn_inst_free) {
        fprintf(stderr, "missing required Aether SDK v2 exports in %s\n", dll_path);
        FreeLibrary(mod);
        return 2;
    }

    uint32_t sv = fn_schema();
    char *ver = fn_ver();
    printf("Aether Windows SDK v2: version=%s schema=%u\n", ver ? ver : "?", sv);
    fn_free(ver);
    if (sv != 2) {
        FreeLibrary(mod);
        return 3;
    }

    const char *cfg =
        "{\"schema_version\":2,\"inbound\":{\"socks\":\"127.0.0.1:18198\"},"
        "\"transport\":{\"protocol\":\"masque\",\"ip\":\"v4\",\"scan\":{\"mode\":\"turbo\"}}}";

    char *vr = fn_val(cfg);
    int valid = vr && strstr(vr, "\"valid\":true") != NULL;
    printf("validate=%s\n", vr ? vr : "(null)");
    fn_free(vr);
    if (!valid) {
        FreeLibrary(mod);
        return 4;
    }

    char *created = fn_new(cfg);
    uint64_t id = parse_u64_field(created, "\"instance\"");
    printf("created=%s\n", created ? created : "(null)");
    fn_free(created);
    if (!id) {
        FreeLibrary(mod);
        return 5;
    }

    fn_free(fn_ev(id, on_event, NULL));
    char *st = fn_stats(id);
    printf("stats=%s\n", st ? st : "(null)");
    fn_free(st);

    if (argc > 2 && strcmp(argv[2], "--live") == 0) {
        char *rs = fn_start(id);
        printf("start=%s\n", rs ? rs : "(null)");
        fn_free(rs);
        Sleep(5000);
        char *rstop = fn_stop(id);
        printf("stop=%s\n", rstop ? rstop : "(null)");
        fn_free(rstop);
    }

    fn_free(fn_inst_free(id));
    FreeLibrary(mod);
    printf("WIN_SDK_V2_OK events=%ld\n", (long)g_event_count);
    return 0;
}
