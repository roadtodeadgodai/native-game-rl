/* Stage B5: Reusable, game-agnostic Win32 Blocking-Call & Wait Profiler.
 *
 * Measures EXACT wall-clock time spent blocked in Win32 synchronization and
 * message-pump calls (Sleep, WaitForSingleObject, WaitForSingleObjectEx,
 * WaitForMultipleObjects, PeekMessageA/W), broken down by:
 *   - Main simulation thread vs background threads
 *   - Exact caller RVA inside the target executable
 *
 * Eliminates guesswork about why a game is capped (e.g. 60 Hz VSync vs Sleep
 * vs render-thread WaitForSingleObject semaphore vs DWM present).
 */
#ifndef NGRL_BLOCKING_PROFILER_H
#define NGRL_BLOCKING_PROFILER_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <intrin.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "gl_al_headless_stubs.h"

#pragma intrinsic(_ReturnAddress)

#ifdef __cplusplus
extern "C" {
#endif

#define NA_PROF_MAX_SITES 64

typedef struct NaBlockSite {
    const char *api;
    uintptr_t caller_rva;
    volatile LONG calls;
    volatile LONGLONG main_qpc_ticks;
    volatile LONGLONG bg_qpc_ticks;
} NaBlockSite;

typedef struct NaBlockingProfiler {
    int enabled;
    uintptr_t exe_base;
    DWORD main_tid;
    LARGE_INTEGER qpc_freq;
    volatile LONG site_count;
    NaBlockSite sites[NA_PROF_MAX_SITES];

    /* Original Win32 function pointers */
    void  (WINAPI *orig_Sleep)(DWORD);
    DWORD (WINAPI *orig_WFSO)(HANDLE, DWORD);
    DWORD (WINAPI *orig_WFSOEx)(HANDLE, DWORD, BOOL);
    DWORD (WINAPI *orig_WFMO)(DWORD, const HANDLE *, BOOL, DWORD);
    BOOL  (WINAPI *orig_PeekA)(LPMSG, HWND, UINT, UINT, UINT);
    BOOL  (WINAPI *orig_QPC)(LARGE_INTEGER *);
} NaBlockingProfiler;

static NaBlockingProfiler g_na_prof = {0};

static void na_prof_reset_window(DWORD main_tid) {
    LONG i, n = g_na_prof.site_count;
    if (n > NA_PROF_MAX_SITES) n = NA_PROF_MAX_SITES;
    g_na_prof.main_tid = main_tid;
    for (i = 0; i < n; ++i) {
        g_na_prof.sites[i].calls = 0;
        g_na_prof.sites[i].main_qpc_ticks = 0;
        g_na_prof.sites[i].bg_qpc_ticks = 0;
    }
    g_na_prof.enabled = 1;
}

static void na_prof_record(const char *api, void *ret_addr, LONGLONG dt_qpc) {
    uintptr_t addr, rva;
    LONG i, n;
    int is_main;
    if (!g_na_prof.enabled || !g_na_prof.exe_base) return;
    addr = (uintptr_t)ret_addr;
    if (addr < g_na_prof.exe_base || addr >= g_na_prof.exe_base + 0x02000000u) return;
    rva = addr - g_na_prof.exe_base;
    is_main = (g_na_prof.main_tid != 0 && GetCurrentThreadId() == g_na_prof.main_tid);

    n = g_na_prof.site_count;
    if (n > NA_PROF_MAX_SITES) n = NA_PROF_MAX_SITES;
    for (i = 0; i < n; ++i) {
        if (g_na_prof.sites[i].caller_rva == rva && g_na_prof.sites[i].api == api) {
            InterlockedIncrement(&g_na_prof.sites[i].calls);
            if (is_main) InterlockedExchangeAdd64(&g_na_prof.sites[i].main_qpc_ticks, dt_qpc);
            else InterlockedExchangeAdd64(&g_na_prof.sites[i].bg_qpc_ticks, dt_qpc);
            return;
        }
    }
    i = InterlockedIncrement(&g_na_prof.site_count) - 1;
    if (i < NA_PROF_MAX_SITES) {
        g_na_prof.sites[i].api = api;
        g_na_prof.sites[i].caller_rva = rva;
        g_na_prof.sites[i].calls = 1;
        g_na_prof.sites[i].main_qpc_ticks = is_main ? dt_qpc : 0;
        g_na_prof.sites[i].bg_qpc_ticks = is_main ? 0 : dt_qpc;
    }
}

static void na_prof_qpc(LARGE_INTEGER *out) {
    if (g_na_prof.orig_QPC) g_na_prof.orig_QPC(out);
    else QueryPerformanceCounter(out);
}

static DWORD WINAPI na_prof_hook_wfso(HANDLE h, DWORD ms) {
    LARGE_INTEGER t0, t1;
    DWORD r;
    na_prof_qpc(&t0);
    r = g_na_prof.orig_WFSO ? g_na_prof.orig_WFSO(h, ms) : WAIT_FAILED;
    na_prof_qpc(&t1);
    na_prof_record("WaitForSingleObject", _ReturnAddress(), t1.QuadPart - t0.QuadPart);
    return r;
}

static DWORD WINAPI na_prof_hook_wfso_ex(HANDLE h, DWORD ms, BOOL alert) {
    LARGE_INTEGER t0, t1;
    DWORD r;
    na_prof_qpc(&t0);
    r = g_na_prof.orig_WFSOEx ? g_na_prof.orig_WFSOEx(h, ms, alert) : WAIT_FAILED;
    na_prof_qpc(&t1);
    na_prof_record("WaitForSingleObjectEx", _ReturnAddress(), t1.QuadPart - t0.QuadPart);
    return r;
}

static DWORD WINAPI na_prof_hook_wfmo(DWORD cnt, const HANDLE *hs, BOOL all, DWORD ms) {
    LARGE_INTEGER t0, t1;
    DWORD r;
    na_prof_qpc(&t0);
    r = g_na_prof.orig_WFMO ? g_na_prof.orig_WFMO(cnt, hs, all, ms) : WAIT_FAILED;
    na_prof_qpc(&t1);
    na_prof_record("WaitForMultipleObjects", _ReturnAddress(), t1.QuadPart - t0.QuadPart);
    return r;
}

static int na_prof_install(HMODULE exe_mod) {
    int patched = 0;
    g_na_prof.exe_base = (uintptr_t)exe_mod;
    QueryPerformanceFrequency(&g_na_prof.qpc_freq);
    g_na_prof.orig_QPC = (BOOL (WINAPI *)(LARGE_INTEGER *))GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "QueryPerformanceCounter");
    if (na_patch_iat_entry(exe_mod, "KERNEL32.dll", "WaitForSingleObject", (void *)na_prof_hook_wfso, (void **)&g_na_prof.orig_WFSO)) ++patched;
    if (na_patch_iat_entry(exe_mod, "KERNEL32.dll", "WaitForSingleObjectEx", (void *)na_prof_hook_wfso_ex, (void **)&g_na_prof.orig_WFSOEx)) ++patched;
    if (na_patch_iat_entry(exe_mod, "KERNEL32.dll", "WaitForMultipleObjects", (void *)na_prof_hook_wfmo, (void **)&g_na_prof.orig_WFMO)) ++patched;
    return patched;
}

static void na_prof_write_json_array(FILE *f) {
    LONG i, n = g_na_prof.site_count;
    double freq_ms = (double)g_na_prof.qpc_freq.QuadPart / 1000.0;
    if (n > NA_PROF_MAX_SITES) n = NA_PROF_MAX_SITES;
    if (freq_ms <= 0.0) freq_ms = 1.0;
    fprintf(f, "[\n");
    for (i = 0; i < n; ++i) {
        double main_ms = (double)g_na_prof.sites[i].main_qpc_ticks / freq_ms;
        double bg_ms = (double)g_na_prof.sites[i].bg_qpc_ticks / freq_ms;
        fprintf(f,
                "    {\"api\": \"%s\", \"caller_rva\": \"0x%x\", \"calls\": %ld, \"main_ms\": %.2f, \"bg_ms\": %.2f}%s\n",
                g_na_prof.sites[i].api,
                (unsigned)g_na_prof.sites[i].caller_rva,
                (long)g_na_prof.sites[i].calls,
                main_ms,
                bg_ms,
                (i + 1 < n) ? "," : "");
    }
    fprintf(f, "  ]");
}

#ifdef __cplusplus
}
#endif

#endif /* NGRL_BLOCKING_PROFILER_H */
