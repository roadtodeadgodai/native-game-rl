/* Reusable, game-agnostic binary SHM worker core matching NativeEnvV1.
 *
 * Provides:
 *   - Fixed 4096-byte NaShmSlot binary protocol (NativeEnvV1 command IDs)
 *   - Win32 Auto-Reset REQ/ACK Event signaling
 *   - HIGH_PRIORITY_CLASS + Windows EcoQoS disable + CPU core affinity pinning
 *   - Deterministic 128-bit FNV-1a parity hash helper
 *   - Generic callback-driven event loop so game adapters stay thin (<200 LOC)
 */
#ifndef NGRL_SHM_WORKER_CORE_H
#define NGRL_SHM_WORKER_CORE_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NA_SHM_SLOT_BYTES      4096u
#define NA_SHM_MAX_ACTIONS     8u
#define NA_SHM_MAX_OBS         64u
#define NA_SHM_TEXT_BYTES      64u
#define NA_SHM_PROTOCOL_MAGIC  0x4E415631u /* "NAV1" */

/* NativeEnvV1 command IDs matching native_game_rl/protocol.py */
#define NA_CMD_NOP              0u
#define NA_CMD_STEP             1u
#define NA_CMD_CONSOLE          2u
#define NA_CMD_RESET_FAST       3u
#define NA_CMD_RESET_SEED       4u
#define NA_CMD_SNAPSHOT_SAVE    5u
#define NA_CMD_SNAPSHOT_RESTORE 6u
#define NA_CMD_PARITY_HASH      7u
#define NA_CMD_EXIT             9u

#define NA_STATUS_OK            0u
#define NA_STATUS_READY         1u
#define NA_STATUS_ERR_UNSUPP    2u
#define NA_STATUS_ERR_FAILED    3u
#define NA_STATUS_EXITING       9u

typedef struct NaShmSlot {
    /* Request header: bytes 0..55 (56 bytes) */
    volatile uint32_t magic;
    volatile uint32_t cmd;
    volatile uint32_t n_ticks;
    volatile uint32_t action_count;
    volatile uint32_t actions[NA_SHM_MAX_ACTIONS];
    volatile uint32_t arg_u32;
    volatile uint32_t arg2_u32;

    /* Response header: bytes 56..127 (72 bytes) */
    volatile uint32_t status;
    volatile uint32_t executed_ticks;
    volatile uint32_t dirty_pages;
    volatile uint32_t snapshot_bytes;
    volatile uint32_t terminated;
    volatile uint32_t truncated;
    volatile float    reward;
    volatile uint32_t obs_count;
    volatile uint64_t qpc_delta;
    volatile uint64_t qpc_freq;
    volatile uint64_t parity_hash_lo;
    volatile uint64_t parity_hash_hi;
    volatile uint32_t frame_counter;
    volatile uint32_t episode_seed;

    /* Observation vector: bytes 128..383 (256 bytes) */
    float obs[NA_SHM_MAX_OBS];

    /* Optional text command: bytes 384..447 (64 bytes) */
    char text_cmd[NA_SHM_TEXT_BYTES];

    /* Adapter-specific payload: bytes 448..4095 */
    uint8_t extra[NA_SHM_SLOT_BYTES - 448u];
} NaShmSlot;

typedef char na_shm_slot_size_check[(sizeof(NaShmSlot) == NA_SHM_SLOT_BYTES) ? 1 : -1];

typedef struct NaShmContext {
    HANDLE h_map;
    HANDLE h_req;
    HANDLE h_ack;
    unsigned char *base_view;
    NaShmSlot *slot;
    uint32_t slot_index;
    LARGE_INTEGER qpc_freq;
    int initialized;
} NaShmContext;

typedef struct NaHash128 {
    uint64_t lo;
    uint64_t hi;
} NaHash128;

static void na_hash128_init(NaHash128 *h) {
    h->lo = 0xcbf29ce484222325ULL;
    h->hi = 0x84222325cbf29ce4ULL;
}

static void na_hash128_update(NaHash128 *h, const void *data, size_t len) {
    const unsigned char *p = (const unsigned char *)data;
    size_t i;
    uint64_t lo = h->lo, hi = h->hi;
    for (i = 0; i < len; ++i) {
        lo ^= (uint64_t)p[i];
        lo *= 0x100000001b3ULL;
        hi ^= (uint64_t)p[i] + (lo >> 32);
        hi *= 0x100000001b3ULL;
    }
    h->lo = lo;
    h->hi = hi;
}

/* ============================================================================
 * Priority + EcoQoS opt-out + Core Affinity Pinning
 * ============================================================================ */
static void na_configure_priority_and_affinity(void) {
    wchar_t core_str[32];
    typedef struct { ULONG Version; ULONG ControlMask; ULONG StateMask; } NA_POWER_THROTTLING;
    typedef BOOL (WINAPI *SetProcInfo_t)(HANDLE, int, LPVOID, DWORD);
    SetProcInfo_t p_set_info = (SetProcInfo_t)GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "SetProcessInformation");

    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    if (p_set_info) {
        NA_POWER_THROTTLING pt;
        pt.Version = 1u;
        pt.ControlMask = 1u; /* PROCESS_POWER_THROTTLING_EXECUTION_SPEED */
        pt.StateMask = 0u;   /* Disable EcoQoS throttling */
        p_set_info(GetCurrentProcess(), 4 /* ProcessPowerThrottling */, &pt, sizeof(pt));
    }
    if (GetEnvironmentVariableW(L"NA_WORKER_CORE", core_str, 32) > 0) {
        int core = _wtoi(core_str);
        if (core >= 0 && core < 32) {
            DWORD_PTR mask = ((DWORD_PTR)1u) << (unsigned)core;
            SetProcessAffinityMask(GetCurrentProcess(), mask);
            SetThreadAffinityMask(GetCurrentThread(), mask);
        }
    }
}

static int na_env_flag(const wchar_t *primary, const wchar_t *fallback, int default_val) {
    wchar_t buf[16];
    if (primary && GetEnvironmentVariableW(primary, buf, 16) > 0) {
        return (buf[0] != L'0');
    }
    if (fallback && GetEnvironmentVariableW(fallback, buf, 16) > 0) {
        return (buf[0] != L'0');
    }
    return default_val;
}

static int na_shm_open_named(
    NaShmContext *ctx,
    const wchar_t *shm_name,
    const wchar_t *req_name,
    const wchar_t *ack_name,
    uint32_t slot_index
) {
    memset(ctx, 0, sizeof(*ctx));
    if (!shm_name || !req_name || !ack_name) return 0;
    ctx->slot_index = slot_index;
    ctx->h_map = OpenFileMappingW(FILE_MAP_ALL_ACCESS, FALSE, shm_name);
    ctx->h_req = OpenEventW(EVENT_ALL_ACCESS, FALSE, req_name);
    ctx->h_ack = OpenEventW(EVENT_ALL_ACCESS, FALSE, ack_name);
    if (!ctx->h_map || !ctx->h_req || !ctx->h_ack) return 0;
    ctx->base_view = (unsigned char *)MapViewOfFile(ctx->h_map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    if (!ctx->base_view) return 0;
    ctx->slot = (NaShmSlot *)(ctx->base_view + (size_t)ctx->slot_index * NA_SHM_SLOT_BYTES);
    QueryPerformanceFrequency(&ctx->qpc_freq);
    ctx->slot->magic = NA_SHM_PROTOCOL_MAGIC;
    ctx->slot->qpc_freq = (uint64_t)ctx->qpc_freq.QuadPart;
    ctx->initialized = 1;
    return 1;
}

static int na_shm_open(NaShmContext *ctx) {
    wchar_t shm_name[128], req_name[128], ack_name[128], slot_str[32];
    if (!GetEnvironmentVariableW(L"NA_SHM_NAME", shm_name, 128) ||
        !GetEnvironmentVariableW(L"NA_REQ_EVENT", req_name, 128) ||
        !GetEnvironmentVariableW(L"NA_ACK_EVENT", ack_name, 128) ||
        !GetEnvironmentVariableW(L"NA_SLOT_INDEX", slot_str, 32)) {
        memset(ctx, 0, sizeof(*ctx));
        return 0;
    }
    return na_shm_open_named(ctx, shm_name, req_name, ack_name, (uint32_t)_wtoi(slot_str));
}

static void na_shm_close(NaShmContext *ctx) {
    if (!ctx) return;
    if (ctx->base_view) UnmapViewOfFile(ctx->base_view);
    if (ctx->h_map) CloseHandle(ctx->h_map);
    if (ctx->h_req) CloseHandle(ctx->h_req);
    if (ctx->h_ack) CloseHandle(ctx->h_ack);
    memset(ctx, 0, sizeof(*ctx));
}

typedef struct NaWorkerCallbacks {
    void *user_data;
    void (*on_observe)(void *ud, NaShmSlot *slot);
    uint32_t (*on_step)(void *ud, NaShmSlot *slot, uint32_t n_ticks);
    uint32_t (*on_reset_fast)(void *ud, NaShmSlot *slot, uint32_t seed);
    uint32_t (*on_reset_seed)(void *ud, NaShmSlot *slot, uint32_t seed);
    uint32_t (*on_snapshot_save)(void *ud, NaShmSlot *slot, uint32_t snap_id);
    uint32_t (*on_snapshot_restore)(void *ud, NaShmSlot *slot, uint32_t snap_id);
    uint32_t (*on_parity_hash)(void *ud, NaShmSlot *slot);
    uint32_t (*on_console)(void *ud, NaShmSlot *slot);
} NaWorkerCallbacks;

static void na_shm_run_loop(NaShmContext *ctx, const NaWorkerCallbacks *cb, DWORD wait_timeout_ms) {
    LARGE_INTEGER t0, t1;
    if (!ctx || !ctx->initialized || !cb) return;
    if (wait_timeout_ms == 0u) wait_timeout_ms = 300000u;

    /* Populate initial observation and signal READY */
    if (cb->on_observe) cb->on_observe(cb->user_data, ctx->slot);
    ctx->slot->magic = NA_SHM_PROTOCOL_MAGIC;
    ctx->slot->qpc_freq = (uint64_t)ctx->qpc_freq.QuadPart;
    ctx->slot->status = NA_STATUS_READY;
    SetEvent(ctx->h_ack);

    for (;;) {
        DWORD wr = WaitForSingleObject(ctx->h_req, wait_timeout_ms);
        uint32_t cmd, status = NA_STATUS_OK;
        if (wr != WAIT_OBJECT_0) break;
        cmd = ctx->slot->cmd;
        if (cmd == NA_CMD_EXIT) {
            ctx->slot->status = NA_STATUS_EXITING;
            SetEvent(ctx->h_ack);
            break;
        }
        ctx->slot->executed_ticks = 0u;
        ctx->slot->dirty_pages = 0u;
        QueryPerformanceCounter(&t0);

        switch (cmd) {
            case NA_CMD_NOP:
                if (cb->on_observe) cb->on_observe(cb->user_data, ctx->slot);
                status = NA_STATUS_OK;
                break;
            case NA_CMD_STEP:
                status = cb->on_step ? cb->on_step(cb->user_data, ctx->slot, ctx->slot->n_ticks) : NA_STATUS_ERR_UNSUPP;
                if (cb->on_observe) cb->on_observe(cb->user_data, ctx->slot);
                break;
            case NA_CMD_RESET_FAST:
                status = cb->on_reset_fast ? cb->on_reset_fast(cb->user_data, ctx->slot, ctx->slot->arg_u32) : NA_STATUS_ERR_UNSUPP;
                if (cb->on_observe) cb->on_observe(cb->user_data, ctx->slot);
                break;
            case NA_CMD_RESET_SEED:
                status = cb->on_reset_seed ? cb->on_reset_seed(cb->user_data, ctx->slot, ctx->slot->arg_u32) : NA_STATUS_ERR_UNSUPP;
                if (cb->on_observe) cb->on_observe(cb->user_data, ctx->slot);
                break;
            case NA_CMD_SNAPSHOT_SAVE:
                status = cb->on_snapshot_save ? cb->on_snapshot_save(cb->user_data, ctx->slot, ctx->slot->arg_u32) : NA_STATUS_ERR_UNSUPP;
                if (cb->on_observe) cb->on_observe(cb->user_data, ctx->slot);
                break;
            case NA_CMD_SNAPSHOT_RESTORE:
                status = cb->on_snapshot_restore ? cb->on_snapshot_restore(cb->user_data, ctx->slot, ctx->slot->arg_u32) : NA_STATUS_ERR_UNSUPP;
                if (cb->on_observe) cb->on_observe(cb->user_data, ctx->slot);
                break;
            case NA_CMD_PARITY_HASH:
                status = cb->on_parity_hash ? cb->on_parity_hash(cb->user_data, ctx->slot) : NA_STATUS_ERR_UNSUPP;
                break;
            case NA_CMD_CONSOLE:
                status = cb->on_console ? cb->on_console(cb->user_data, ctx->slot) : NA_STATUS_ERR_UNSUPP;
                if (cb->on_observe) cb->on_observe(cb->user_data, ctx->slot);
                break;
            default:
                status = NA_STATUS_ERR_UNSUPP;
                break;
        }

        QueryPerformanceCounter(&t1);
        ctx->slot->qpc_delta = (uint64_t)(t1.QuadPart - t0.QuadPart);
        ctx->slot->status = status;
        SetEvent(ctx->h_ack);
    }
}

#ifdef __cplusplus
}
#endif

#endif /* NGRL_SHM_WORKER_CORE_H */
