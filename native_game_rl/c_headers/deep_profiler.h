/* Reusable, game-agnostic x86 Deep Native Profiler for Stage B8 (Semantic CPU Optimization).
 *
 * Provides two zero-dependency in-process profiling engines for ANY 32-bit x86 Windows game:
 *
 *   1. ABI-Universal Call-Site Inclusive Wall-vs-CPU-Cycle Profiler:
 *      - Patches arbitrary `E8 rel32` direct call sites inside any hot engine function
 *        (e.g. a game main Update()/Process() tick function) to tiny RWX x86 stubs.
 *      - Preserves ALL calling conventions (__cdecl, __stdcall, __thiscall ECX, __fastcall ECX/EDX,
 *        64-bit EDX:EAX, XMM0, x87 ST(0), EFLAGS) with zero stack frame shift and depth-16 recursion.
 *      - Measures BOTH wall-clock time (QueryPerformanceCounter) AND true on-CPU thread cycles
 *        (QueryThreadCycleTime) per call site, cleanly separating CPU compute vs sync/wait time!
 *
 *   2. High-Frequency EIP + EBP Frame-Chain Stack Sampler:
 *      - Samples the simulation thread during a bounded active-gameplay window (~2-4 kHz).
 *      - Captures exclusive EIP + inclusive EBP return-address chain (strictly stack-bounds checked),
 *        resolving each hit to (module_name, RVA) for Top-50 Exclusive/Inclusive hotspot ranking.
 */
#ifndef NGRL_DEEP_PROFILER_H
#define NGRL_DEEP_PROFILER_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "gl_al_headless_stubs.h"

#ifdef __cplusplus
extern "C" {
#endif

#define NA_DP_MAX_SITES       1536u
#define NA_DP_MAX_RECURSION   16u
#define NA_DP_STUB_STRIDE     128u
#define NA_DP_MAX_SAMPLES     8192u
#define NA_DP_MAX_STACK_DEPTH 14u
#define NA_DP_MAX_PC_BUCKETS  2048u

typedef struct NaDpCallSite {
    uintptr_t site_rva;
    uintptr_t target_rva;
    void *site_addr;
    void *target_addr;
    void *stub_addr;
    void *ret_stack[NA_DP_MAX_RECURSION];
    uint64_t t0_qpc[NA_DP_MAX_RECURSION];
    uint64_t t0_cyc[NA_DP_MAX_RECURSION];
    uint32_t depth;
    volatile uint64_t calls;
    volatile uint64_t wall_qpc_sum;
    volatile uint64_t cpu_cyc_sum;
} NaDpCallSite;

typedef struct NaDpPcBucket {
    uintptr_t addr;
    uintptr_t mod_base;
    char mod_name[32];
    uint32_t excl_hits;
    uint32_t incl_hits;
} NaDpPcBucket;

typedef struct NaDpState {
    uintptr_t exe_base;
    LARGE_INTEGER qpc_freq;
    volatile DWORD sim_tid;
    volatile int enabled;
    int measure_cycles;
    int sampler_gate_enabled;
    int sampler_use_sleep;
    unsigned site_count;
    unsigned char *stub_pool;
    NaDpCallSite sites[NA_DP_MAX_SITES];

    /* Calibration: measured CPU cycles per wall microsecond on the sim thread */
    double cycles_per_us;

    /* High-frequency EIP/EBP stack sampler */
    HANDLE sampler_thread;
    HANDLE sim_thread_handle;
    volatile LONG sampler_stop;
    uint32_t sample_count;
    uintptr_t raw_eip[NA_DP_MAX_SAMPLES];
    uintptr_t raw_stack[NA_DP_MAX_SAMPLES][NA_DP_MAX_STACK_DEPTH];
    uint8_t raw_depth[NA_DP_MAX_SAMPLES];
    uintptr_t sim_stack_lo;
    uintptr_t sim_stack_hi;

    /* Aggregated exclusive/inclusive PC buckets */
    unsigned bucket_count;
    NaDpPcBucket buckets[NA_DP_MAX_PC_BUCKETS];
} NaDpState;

static NaDpState g_na_dp = {0};

static void na_dp_init(uintptr_t exe_base) {
    memset(&g_na_dp, 0, sizeof(g_na_dp));
    g_na_dp.exe_base = exe_base;
    g_na_dp.measure_cycles = 1;
    QueryPerformanceFrequency(&g_na_dp.qpc_freq);
    g_na_dp.stub_pool = (unsigned char *)VirtualAlloc(
        NULL,
        (size_t)NA_DP_MAX_SITES * NA_DP_STUB_STRIDE,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_EXECUTE_READWRITE
    );
}

/* Calibrate true cycles/us on the simulation thread (must run on sim thread briefly, ~5 ms) */
static double na_dp_calibrate_cycles_per_us(void) {
    LARGE_INTEGER t0, t1;
    ULONG64 c0 = 0, c1 = 0;
    volatile uint32_t acc = 0x12345678u;
    int i;
    HANDLE h = GetCurrentThread();
    QueryPerformanceCounter(&t0);
    QueryThreadCycleTime(h, &c0);
    for (i = 0; i < 600000; ++i) {
        acc = acc * 1664525u + 1013904223u;
    }
    QueryThreadCycleTime(h, &c1);
    QueryPerformanceCounter(&t1);
    (void)acc;
    {
        double us = ((double)(t1.QuadPart - t0.QuadPart) * 1e6) / (double)g_na_dp.qpc_freq.QuadPart;
        double cpu = (us > 1.0 && c1 > c0) ? ((double)(c1 - c0) / us) : 3500.0;
        g_na_dp.cycles_per_us = cpu;
        return cpu;
    }
}

static void WINAPI na_dp_on_enter(uint32_t idx, void *caller_ret) {
    NaDpCallSite *s;
    uint32_t d;
    if (idx >= g_na_dp.site_count) return;
    s = &g_na_dp.sites[idx];
    d = s->depth;
    if (d < NA_DP_MAX_RECURSION) {
        s->ret_stack[d] = caller_ret;
        if (g_na_dp.enabled && (!g_na_dp.sim_tid || GetCurrentThreadId() == g_na_dp.sim_tid)) {
            LARGE_INTEGER q;
            ULONG64 cyc = 0;
            QueryPerformanceCounter(&q);
            if (g_na_dp.measure_cycles) QueryThreadCycleTime(GetCurrentThread(), &cyc);
            s->t0_qpc[d] = (uint64_t)q.QuadPart;
            s->t0_cyc[d] = (uint64_t)cyc;
        } else {
            s->t0_qpc[d] = 0u;
            s->t0_cyc[d] = 0u;
        }
        s->depth = d + 1u;
    }
}

static void *WINAPI na_dp_on_exit(uint32_t idx) {
    NaDpCallSite *s;
    uint32_t d;
    void *ret_addr;
    if (idx >= g_na_dp.site_count) return NULL;
    s = &g_na_dp.sites[idx];
    if (s->depth == 0u) return NULL;
    d = --s->depth;
    ret_addr = s->ret_stack[d];
    if (s->t0_qpc[d] != 0u) {
        LARGE_INTEGER q;
        ULONG64 cyc = 0;
        QueryPerformanceCounter(&q);
        if (g_na_dp.measure_cycles) QueryThreadCycleTime(GetCurrentThread(), &cyc);
        ++s->calls;
        if ((uint64_t)q.QuadPart >= s->t0_qpc[d]) {
            s->wall_qpc_sum += ((uint64_t)q.QuadPart - s->t0_qpc[d]);
        }
        if (g_na_dp.measure_cycles && (uint64_t)cyc >= s->t0_cyc[d]) {
            s->cpu_cyc_sum += ((uint64_t)cyc - s->t0_cyc[d]);
        }
    }
    return ret_addr;
}

static void na_dp_emit_u32(unsigned char **p, uint32_t v) {
    memcpy(*p, &v, 4);
    *p += 4;
}

static void na_dp_emit_rel32(unsigned char **p, unsigned char op, const void *target) {
    uintptr_t next_ip = (uintptr_t)(*p + 5);
    int32_t rel = (int32_t)((intptr_t)(uintptr_t)target - (intptr_t)next_ip);
    *(*p)++ = op;
    memcpy(*p, &rel, 4);
    *p += 4;
}

/* Instrument one `E8 rel32` direct call site with an ABI-universal wall+cycle timing stub. */
static int na_dp_instrument_site(uintptr_t site_rva) {
    unsigned idx;
    unsigned char *site_ptr;
    unsigned char *stub;
    unsigned char *p;
    unsigned char *post_ret_addr;
    unsigned char *patch_post_imm;
    void *orig_target = NULL;
    int32_t orig_rel = 0;

    if (!g_na_dp.stub_pool || g_na_dp.site_count >= NA_DP_MAX_SITES) return 0;
    site_ptr = (unsigned char *)(g_na_dp.exe_base + site_rva);
    if (site_ptr[0] != 0xE8u) return 0;
    memcpy(&orig_rel, site_ptr + 1, 4);
    orig_target = (void *)((intptr_t)(uintptr_t)(site_ptr + 5) + (intptr_t)orig_rel);

    idx = g_na_dp.site_count;
    stub = g_na_dp.stub_pool + (size_t)idx * NA_DP_STUB_STRIDE;
    p = stub;

    /* ---- Pre-call entry ---- */
    *p++ = 0x9Cu;                   /* pushfd */
    *p++ = 0x50u;                   /* push eax */
    *p++ = 0x51u;                   /* push ecx */
    *p++ = 0x52u;                   /* push edx */
    /* push dword ptr [esp + 16] (caller_ret) */
    *p++ = 0xFFu; *p++ = 0x74u; *p++ = 0x24u; *p++ = 0x10u;
    /* push imm32(idx) */
    *p++ = 0x68u; na_dp_emit_u32(&p, (uint32_t)idx);
    /* call na_dp_on_enter (__stdcall cleans 8 bytes) */
    na_dp_emit_rel32(&p, 0xE8u, (const void *)na_dp_on_enter);
    *p++ = 0x5Au;                   /* pop edx */
    *p++ = 0x59u;                   /* pop ecx */
    *p++ = 0x58u;                   /* pop eax */
    *p++ = 0x9Du;                   /* popfd */
    /* mov dword ptr [esp], imm32(post_ret_addr) */
    *p++ = 0xC7u; *p++ = 0x04u; *p++ = 0x24u;
    patch_post_imm = p;
    na_dp_emit_u32(&p, 0u);
    /* jmp orig_target */
    na_dp_emit_rel32(&p, 0xE9u, orig_target);

    /* ---- Post-call return trampoline ---- */
    post_ret_addr = p;
    {
        uint32_t pa = (uint32_t)(uintptr_t)post_ret_addr;
        memcpy(patch_post_imm, &pa, 4);
    }
    /* sub esp, 4 (reserve saved_ret slot) */
    *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x04u;
    *p++ = 0x9Cu;                   /* pushfd */
    *p++ = 0x50u;                   /* push eax */
    *p++ = 0x51u;                   /* push ecx */
    *p++ = 0x52u;                   /* push edx */
    /* sub esp, 16; movdqu [esp], xmm0 */
    *p++ = 0x83u; *p++ = 0xECu; *p++ = 0x10u;
    *p++ = 0xF3u; *p++ = 0x0Fu; *p++ = 0x7Fu; *p++ = 0x04u; *p++ = 0x24u;
    /* push imm32(idx) */
    *p++ = 0x68u; na_dp_emit_u32(&p, (uint32_t)idx);
    /* call na_dp_on_exit (__stdcall cleans 4 bytes; returns saved_ret in EAX) */
    na_dp_emit_rel32(&p, 0xE8u, (const void *)na_dp_on_exit);
    /* mov dword ptr [esp + 0x20], eax */
    *p++ = 0x89u; *p++ = 0x44u; *p++ = 0x24u; *p++ = 0x20u;
    /* movdqu xmm0, [esp]; add esp, 16 */
    *p++ = 0xF3u; *p++ = 0x0Fu; *p++ = 0x6Fu; *p++ = 0x04u; *p++ = 0x24u;
    *p++ = 0x83u; *p++ = 0xC4u; *p++ = 0x10u;
    *p++ = 0x5Au;                   /* pop edx */
    *p++ = 0x59u;                   /* pop ecx */
    *p++ = 0x58u;                   /* pop eax */
    *p++ = 0x9Du;                   /* popfd */
    *p++ = 0xC3u;                   /* ret (pops saved_ret!) */

    FlushInstructionCache(GetCurrentProcess(), stub, (size_t)(p - stub));

    g_na_dp.sites[idx].site_rva = site_rva;
    g_na_dp.sites[idx].target_rva = (uintptr_t)orig_target - g_na_dp.exe_base;
    g_na_dp.sites[idx].site_addr = site_ptr;
    g_na_dp.sites[idx].target_addr = orig_target;
    g_na_dp.sites[idx].stub_addr = stub;
    g_na_dp.sites[idx].depth = 0u;
    g_na_dp.sites[idx].calls = 0u;
    g_na_dp.sites[idx].wall_qpc_sum = 0u;
    g_na_dp.sites[idx].cpu_cyc_sum = 0u;
    g_na_dp.site_count = idx + 1u;

    return na_patch_call_site(site_ptr, stub, NULL);
}

static void na_dp_reset_counts(DWORD sim_tid) {
    unsigned i;
    g_na_dp.enabled = 0;
    g_na_dp.sim_tid = sim_tid;
    for (i = 0; i < g_na_dp.site_count; ++i) {
        g_na_dp.sites[i].calls = 0u;
        g_na_dp.sites[i].wall_qpc_sum = 0u;
        g_na_dp.sites[i].cpu_cyc_sum = 0u;
    }
    g_na_dp.enabled = 1;
}

/* ============================================================================
 * High-Frequency In-Process EIP + EBP Frame-Chain Stack Sampler
 * ============================================================================ */
static DWORD WINAPI na_dp_sampler_proc(LPVOID param) {
    LARGE_INTEGER freq, t0, t1;
    int64_t step_qpc;
    (void)param;
    QueryPerformanceFrequency(&freq);
    step_qpc = (freq.QuadPart * 450) / 1000000; /* ~450 us interval (~2.2 kHz) */
    if (step_qpc < 1) step_qpc = 1;

    while (!g_na_dp.sampler_stop && g_na_dp.sample_count < NA_DP_MAX_SAMPLES) {
        QueryPerformanceCounter(&t0);
        if (g_na_dp.sim_thread_handle && (!g_na_dp.sampler_gate_enabled || g_na_dp.enabled)) {
            if (SuspendThread(g_na_dp.sim_thread_handle) != (DWORD)-1) {
                CONTEXT ctx;
                memset(&ctx, 0, sizeof(ctx));
                ctx.ContextFlags = CONTEXT_CONTROL;
                if (GetThreadContext(g_na_dp.sim_thread_handle, &ctx)) {
                    uint32_t sidx = g_na_dp.sample_count++;
                    uintptr_t ebp = (uintptr_t)ctx.Ebp;
                    uintptr_t esp = (uintptr_t)ctx.Esp;
                    uint8_t d = 0u;
                    g_na_dp.raw_eip[sidx] = (uintptr_t)ctx.Eip;
                    while (d < NA_DP_MAX_STACK_DEPTH &&
                           ebp >= esp &&
                           ebp >= g_na_dp.sim_stack_lo &&
                           ebp + 8u <= g_na_dp.sim_stack_hi &&
                           (ebp & 3u) == 0u) {
                        uintptr_t next_ebp = *(const uintptr_t *)ebp;
                        uintptr_t ret_ip = *(const uintptr_t *)(ebp + 4u);
                        if (ret_ip < 0x10000u || ret_ip > 0x7fff0000u) break;
                        g_na_dp.raw_stack[sidx][d++] = ret_ip;
                        if (next_ebp <= ebp || next_ebp - ebp > 0x10000u) break;
                        ebp = next_ebp;
                    }
                    g_na_dp.raw_depth[sidx] = d;
                }
                ResumeThread(g_na_dp.sim_thread_handle);
            }
        }
        /* Low-overhead wait until next sample tick */
        if (g_na_dp.sampler_use_sleep) {
            Sleep(1);
        } else {
            do {
                SwitchToThread();
                QueryPerformanceCounter(&t1);
            } while (!g_na_dp.sampler_stop && (t1.QuadPart - t0.QuadPart) < step_qpc);
        }
    }
    return 0;
}

static void na_dp_sampler_start(DWORD sim_tid) {
    volatile int anchor = 0;
    MEMORY_BASIC_INFORMATION mbi;
    g_na_dp.sample_count = 0u;
    g_na_dp.sampler_stop = 0;
    /* Capture simulation thread stack bounds (caller MUST be on the simulation thread!) */
    if (VirtualQuery((const void *)&anchor, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uintptr_t base = (uintptr_t)mbi.AllocationBase;
        uintptr_t cur = base, hi = base;
        while (VirtualQuery((const void *)cur, &mbi, sizeof(mbi)) == sizeof(mbi) &&
               (uintptr_t)mbi.AllocationBase == base) {
            hi = (uintptr_t)mbi.BaseAddress + (uintptr_t)mbi.RegionSize;
            cur = hi;
        }
        g_na_dp.sim_stack_lo = base;
        g_na_dp.sim_stack_hi = hi;
    }
    g_na_dp.sim_thread_handle = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT, FALSE, sim_tid);
    if (g_na_dp.sim_thread_handle) {
        g_na_dp.sampler_thread = CreateThread(NULL, 0, na_dp_sampler_proc, NULL, 0, NULL);
        if (g_na_dp.sampler_thread && g_na_dp.sampler_use_sleep) {
            SetThreadPriority(g_na_dp.sampler_thread, THREAD_PRIORITY_HIGHEST);
        }
    }
}

static void na_dp_sampler_stop(void) {
    InterlockedExchange(&g_na_dp.sampler_stop, 1);
    if (g_na_dp.sampler_thread) {
        WaitForSingleObject(g_na_dp.sampler_thread, 2000);
        CloseHandle(g_na_dp.sampler_thread);
        g_na_dp.sampler_thread = NULL;
    }
    if (g_na_dp.sim_thread_handle) {
        CloseHandle(g_na_dp.sim_thread_handle);
        g_na_dp.sim_thread_handle = NULL;
    }
}

static void na_dp_record_pc_hit(uintptr_t addr, int is_excl) {
    unsigned i;
    /* Quantize PCs to 16-byte buckets to stay compact while preserving exact function resolution */
    uintptr_t key = addr & ~(uintptr_t)0xFu;
    for (i = 0; i < g_na_dp.bucket_count; ++i) {
        if (g_na_dp.buckets[i].addr == key) {
            if (is_excl) ++g_na_dp.buckets[i].excl_hits;
            else ++g_na_dp.buckets[i].incl_hits;
            return;
        }
    }
    if (g_na_dp.bucket_count < NA_DP_MAX_PC_BUCKETS) {
        NaDpPcBucket *b = &g_na_dp.buckets[g_na_dp.bucket_count++];
        HMODULE mod = NULL;
        b->addr = key;
        b->mod_base = 0u;
        strcpy_s(b->mod_name, sizeof(b->mod_name), "unknown");
        if (GetModuleHandleExA(
                GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                (LPCSTR)addr, &mod) && mod) {
            char path[MAX_PATH];
            b->mod_base = (uintptr_t)mod;
            if (GetModuleFileNameA(mod, path, MAX_PATH) > 0) {
                const char *sl = strrchr(path, '\\');
                strncpy_s(b->mod_name, sizeof(b->mod_name), sl ? sl + 1 : path, _TRUNCATE);
            }
        }
        b->excl_hits = is_excl ? 1u : 0u;
        b->incl_hits = is_excl ? 0u : 1u;
    }
}

static void na_dp_aggregate_samples(void) {
    uint32_t i;
    g_na_dp.bucket_count = 0u;
    for (i = 0; i < g_na_dp.sample_count; ++i) {
        uint8_t d;
        na_dp_record_pc_hit(g_na_dp.raw_eip[i], 1);
        for (d = 0; d < g_na_dp.raw_depth[i]; ++d) {
            na_dp_record_pc_hit(g_na_dp.raw_stack[i][d], 0);
        }
    }
}

static void na_dp_write_json_sections(FILE *f, unsigned ticks_measured) {
    unsigned i;
    double freq = (double)g_na_dp.qpc_freq.QuadPart;
    double cyc_per_us = g_na_dp.cycles_per_us > 1.0 ? g_na_dp.cycles_per_us : 3500.0;
    if (ticks_measured == 0u) ticks_measured = 1u;
    na_dp_aggregate_samples();

    fprintf(f, "  \"deep_profiler_meta\": {\n");
    fprintf(f, "    \"instrumented_callsites\": %u,\n", g_na_dp.site_count);
    fprintf(f, "    \"ticks_measured\": %u,\n", ticks_measured);
    fprintf(f, "    \"calibrated_cycles_per_us\": %.2f,\n", cyc_per_us);
    fprintf(f, "    \"stack_samples_collected\": %u,\n", g_na_dp.sample_count);
    fprintf(f, "    \"pc_buckets\": %u\n", g_na_dp.bucket_count);
    fprintf(f, "  },\n");

    fprintf(f, "  \"callsite_profile\": [\n");
    {
        int first = 1;
        for (i = 0; i < g_na_dp.site_count; ++i) {
            const NaDpCallSite *s = &g_na_dp.sites[i];
            double wall_us_total, cpu_us_total, wall_us_tick, cpu_us_tick, wait_us_tick;
            if (s->calls == 0u) continue;
            wall_us_total = ((double)s->wall_qpc_sum * 1e6) / freq;
            cpu_us_total = (double)s->cpu_cyc_sum / cyc_per_us;
            wall_us_tick = wall_us_total / (double)ticks_measured;
            cpu_us_tick = cpu_us_total / (double)ticks_measured;
            wait_us_tick = wall_us_tick > cpu_us_tick ? (wall_us_tick - cpu_us_tick) : 0.0;
            fprintf(f,
                    "%s    {\"site_rva\": \"0x%x\", \"target_rva\": \"0x%x\", \"calls\": %llu, "
                    "\"wall_us_per_tick\": %.2f, \"cpu_us_per_tick\": %.2f, \"wait_us_per_tick\": %.2f}",
                    first ? "" : ",\n",
                    (unsigned)s->site_rva,
                    (unsigned)s->target_rva,
                    (unsigned long long)s->calls,
                    wall_us_tick,
                    cpu_us_tick,
                    wait_us_tick);
            first = 0;
        }
    }
    fprintf(f, "\n  ],\n");

    fprintf(f, "  \"stack_sample_buckets\": [\n");
    for (i = 0; i < g_na_dp.bucket_count; ++i) {
        const NaDpPcBucket *b = &g_na_dp.buckets[i];
        uintptr_t rva = b->mod_base ? (b->addr - b->mod_base) : b->addr;
        fprintf(f,
                "    {\"module\": \"%s\", \"rva\": \"0x%x\", \"excl_hits\": %u, \"incl_hits\": %u}%s\n",
                b->mod_name,
                (unsigned)rva,
                b->excl_hits,
                b->incl_hits,
                (i + 1u < g_na_dp.bucket_count) ? "," : "");
    }
    fprintf(f, "  ]");
}

/* ABI-exact generic E8 call-site no-op bypass supporting __cdecl (0) and __stdcall/__thiscall (0..24B). */
static uintptr_t __stdcall na_dp_noop_ret0(void) { return 0u; }
static uintptr_t __stdcall na_dp_noop_ret4(uintptr_t a) { (void)a; return 0u; }
static uintptr_t __stdcall na_dp_noop_ret8(uintptr_t a, uintptr_t b) { (void)a; (void)b; return 0u; }
static uintptr_t __stdcall na_dp_noop_ret12(uintptr_t a, uintptr_t b, uintptr_t c) { (void)a; (void)b; (void)c; return 0u; }
static uintptr_t __stdcall na_dp_noop_ret16(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d) { (void)a; (void)b; (void)c; (void)d; return 0u; }
static uintptr_t __stdcall na_dp_noop_ret20(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d, uintptr_t e) { (void)a; (void)b; (void)c; (void)d; (void)e; return 0u; }
static uintptr_t __stdcall na_dp_noop_ret24(uintptr_t a, uintptr_t b, uintptr_t c, uintptr_t d, uintptr_t e, uintptr_t f) { (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return 0u; }

static int na_dp_bypass_call_site(void *site_addr, unsigned stack_cleanup_bytes) {
    void *fn = NULL;
    switch (stack_cleanup_bytes) {
        case 0u:  fn = (void *)na_dp_noop_ret0;  break;
        case 4u:  fn = (void *)na_dp_noop_ret4;  break;
        case 8u:  fn = (void *)na_dp_noop_ret8;  break;
        case 12u: fn = (void *)na_dp_noop_ret12; break;
        case 16u: fn = (void *)na_dp_noop_ret16; break;
        case 20u: fn = (void *)na_dp_noop_ret20; break;
        case 24u: fn = (void *)na_dp_noop_ret24; break;
        default: return 0;
    }
    return na_patch_call_site(site_addr, fn, NULL);
}

#ifdef __cplusplus
}
#endif

#endif /* NGRL_DEEP_PROFILER_H */
