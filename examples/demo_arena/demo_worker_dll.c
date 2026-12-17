/* Thin Native Adapter DLL for Demo Arena (~190 LOC).
 *
 * Demonstrates the exact 3-hook blueprint used to turn an unmodified 32-bit
 * Windows game into a fast, bit-exact RL + Lookahead environment:
 *   1. Pre-entry bootstrap (`NGRLBootstrap`) patches only 2 IAT imports:
 *        - KERNEL32.dll!Sleep          -> synchronous game-loop takeover
 *        - USER32.dll!GetAsyncKeyState -> deterministic virtual input injection
 *   2. Memory state discovery: locates `DemoArenaState` in the host .data
 *      section via its signature header (no source edits to demo_game.c).
 *   3. Connects directly to `shm_worker_core.h` (Win32 Shared Memory + Events)
 *      and `dirty_snapshot.h` (sub-millisecond VEH CoW memory snapshots).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <string.h>

#include "gl_al_headless_stubs.h"
#include "shm_worker_core.h"
#include "dirty_snapshot.h"

#define DEMO_MAGIC_LO 0x4F4D4544u /* "DEMO" */
#define DEMO_MAGIC_HI 0x4E455241u /* "AREN" */
#define NUM_ENEMIES   3
#define TRAIL_LEN     8192

typedef struct DemoEnemy {
    float x, y;
    float vx, vy;
} DemoEnemy;

typedef struct DemoArenaState {
    uint32_t magic_lo;
    uint32_t magic_hi;
    uint32_t version;
    uint32_t tick;
    uint32_t seed;
    uint32_t rng;
    float px, py;
    float vx, vy;
    float coin_x, coin_y;
    int32_t hp;
    int32_t score;
    int32_t game_over;
    DemoEnemy enemies[NUM_ENEMIES];
    float *trail_xy;
    uint32_t trail_head;
} DemoArenaState;

typedef void  (WINAPI *Sleep_t)(DWORD);
typedef SHORT (WINAPI *GetAsyncKeyState_t)(int);

static Sleep_t            g_orig_sleep = NULL;
static GetAsyncKeyState_t g_orig_get_key = NULL;

static NaShmContext           g_shm;
static NaDirtySnapshotEngine *g_snap = NULL;
static DemoArenaState        *g_game = NULL;

static int      g_use_stubs = 1;
static int      g_bootstrapped = 0;
static uint32_t g_ticks_remaining = 0u;
static uint32_t g_ticks_requested = 0u;
static uint32_t g_current_action = 0u; /* 0=idle, 1=U, 2=D, 3=R, 4=L, 5=UR, 6=DR, 7=DL, 8=UL */
static int      g_press_reset_key = 0;
static int32_t  g_prev_score = 0;
static int32_t  g_prev_hp = 3;
static LARGE_INTEGER g_step_t0;

/* Scan writable sections of the host .exe for the DemoArenaState signature */
static DemoArenaState *find_game_state(HMODULE exe) {
    unsigned char *base = (unsigned char *)exe;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS32 *nt = (IMAGE_NT_HEADERS32 *)(base + dos->e_lfanew);
    IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    WORD i;
    for (i = 0; i < nt->FileHeader.NumberOfSections; ++i) {
        if ((sec[i].Characteristics & IMAGE_SCN_MEM_WRITE) && sec[i].Misc.VirtualSize >= sizeof(DemoArenaState)) {
            unsigned char *p = base + sec[i].VirtualAddress;
            size_t len = sec[i].Misc.VirtualSize - sizeof(DemoArenaState);
            size_t off;
            for (off = 0; off <= len; off += 4u) {
                uint32_t *w = (uint32_t *)(p + off);
                if (w[0] == DEMO_MAGIC_LO && w[1] == DEMO_MAGIC_HI && w[2] == 1u) {
                    return (DemoArenaState *)w;
                }
            }
        }
    }
    return NULL;
}

static void fill_observation(NaShmSlot *slot) {
    float *o = slot->obs;
    int i;
    if (!g_game) {
        slot->obs_count = 0u;
        return;
    }
    o[0] = g_game->px / 320.0f;
    o[1] = g_game->py / 240.0f;
    o[2] = g_game->vx / 5.0f;
    o[3] = g_game->vy / 5.0f;
    o[4] = g_game->coin_x / 320.0f;
    o[5] = g_game->coin_y / 240.0f;
    o[6] = (float)g_game->hp / 3.0f;
    o[7] = (float)g_game->score;
    for (i = 0; i < NUM_ENEMIES; ++i) {
        o[8 + i * 2] = g_game->enemies[i].x / 320.0f;
        o[9 + i * 2] = g_game->enemies[i].y / 240.0f;
    }
    slot->obs_count = 14u;
    slot->frame_counter = g_game->tick;
    slot->episode_seed = g_game->seed;
    slot->terminated = g_game->game_over ? 1u : 0u;
    slot->truncated = 0u;

    {
        float dscore = (float)(g_game->score - g_prev_score);
        float dhp = (float)(g_game->hp - g_prev_hp);
        slot->reward = dscore + dhp * 5.0f;
        g_prev_score = g_game->score;
        g_prev_hp = g_game->hp;
    }
}

static void compute_parity_hash(NaShmSlot *slot) {
    NaHash128 h;
    na_hash128_init(&h);
    if (g_game) {
        /* Hash all deterministic simulation fields + heap trail */
        na_hash128_update(&h, &g_game->tick, sizeof(g_game->tick));
        na_hash128_update(&h, &g_game->seed, sizeof(g_game->seed));
        na_hash128_update(&h, &g_game->rng, sizeof(g_game->rng));
        na_hash128_update(&h, &g_game->px, sizeof(float) * 6u);
        na_hash128_update(&h, &g_game->hp, sizeof(int32_t) * 3u);
        na_hash128_update(&h, g_game->enemies, sizeof(g_game->enemies));
        na_hash128_update(&h, &g_game->trail_head, sizeof(g_game->trail_head));
        if (g_game->trail_xy) {
            na_hash128_update(&h, g_game->trail_xy, TRAIL_LEN * 2u * sizeof(float));
        }
    }
    slot->parity_hash_lo = h.lo;
    slot->parity_hash_hi = h.hi;
}

static void init_bridge_once(void) {
    if (g_bootstrapped) return;
    g_bootstrapped = 1;
    g_use_stubs = na_env_flag(L"NA_USE_STUBS", NULL, 1);
    na_configure_priority_and_affinity();
    g_game = find_game_state(GetModuleHandleW(NULL));
    if (!na_shm_open(&g_shm)) return;

    /* Initialize in-process VEH CoW snapshot engine and exclude our exact SHM mapping */
    g_snap = na_snap_alloc_engine();
    if (g_snap) {
        if (g_shm.base_view) {
            MEMORY_BASIC_INFORMATION shm_mbi;
            if (VirtualQuery(g_shm.base_view, &shm_mbi, sizeof(shm_mbi)) == sizeof(shm_mbi)) {
                na_snap_exclude_range(g_snap, shm_mbi.BaseAddress, shm_mbi.RegionSize);
            } else {
                na_snap_exclude_range(g_snap, g_shm.base_view, NA_SHM_SLOT_BYTES);
            }
        }
        na_snap_init(g_snap, NA_SNAP_TRACK_DEFAULT);
        if (g_game && g_game->trail_xy) {
            na_snap_register_range(g_snap, g_game->trail_xy, TRAIL_LEN * 2u * sizeof(float));
        }
    }

    if (g_game) {
        g_prev_score = g_game->score;
        g_prev_hp = g_game->hp;
    }
    fill_observation(g_shm.slot);
    compute_parity_hash(g_shm.slot);
    g_shm.slot->status = NA_STATUS_READY;
    SetEvent(g_shm.h_ack);
}

static SHORT WINAPI hook_GetAsyncKeyState(int vkey) {
    if (!g_shm.initialized) {
        return g_orig_get_key ? g_orig_get_key(vkey) : 0;
    }
    if (vkey == 'R' && g_press_reset_key) {
        g_press_reset_key = 0;
        return (SHORT)0x8000;
    }
    switch (vkey) {
        case VK_UP:
            return (g_current_action == 1u || g_current_action == 5u || g_current_action == 8u) ? (SHORT)0x8000 : 0;
        case VK_DOWN:
            return (g_current_action == 2u || g_current_action == 6u || g_current_action == 7u) ? (SHORT)0x8000 : 0;
        case VK_RIGHT:
            return (g_current_action == 3u || g_current_action == 5u || g_current_action == 6u) ? (SHORT)0x8000 : 0;
        case VK_LEFT:
            return (g_current_action == 4u || g_current_action == 7u || g_current_action == 8u) ? (SHORT)0x8000 : 0;
        default:
            return 0;
    }
}

static void WINAPI hook_Sleep(DWORD ms) {
    if (!g_bootstrapped) {
        init_bridge_once();
    }
    if (!g_shm.initialized) {
        if (g_orig_sleep) g_orig_sleep(ms);
        return;
    }

    /* If we are mid-step, finish remaining ticks before acknowledging Python */
    if (g_ticks_remaining > 0u) {
        if (!g_use_stubs && g_orig_sleep) {
            g_orig_sleep(ms);
        }
        --g_ticks_remaining;
        if (g_ticks_remaining > 0u) {
            return;
        }
        /* Completed all requested ticks -> publish observation & wake Python */
        {
            LARGE_INTEGER t1;
            QueryPerformanceCounter(&t1);
            g_shm.slot->executed_ticks = g_ticks_requested;
            g_shm.slot->qpc_delta = (uint64_t)(t1.QuadPart - g_step_t0.QuadPart);
            fill_observation(g_shm.slot);
            g_shm.slot->status = NA_STATUS_OK;
            SetEvent(g_shm.h_ack);
        }
    }

    /* Command dispatch loop: process instant commands immediately; yield on STEP */
    for (;;) {
        DWORD wr = WaitForSingleObject(g_shm.h_req, 300000u);
        uint32_t cmd;
        LARGE_INTEGER t0, t1;
        if (wr != WAIT_OBJECT_0) ExitProcess(0);

        cmd = g_shm.slot->cmd;
        g_shm.slot->executed_ticks = 0u;
        g_shm.slot->dirty_pages = 0u;
        QueryPerformanceCounter(&t0);

        if (cmd == NA_CMD_EXIT) {
            g_shm.slot->status = NA_STATUS_EXITING;
            SetEvent(g_shm.h_ack);
            if (g_snap) na_snap_free_engine(g_snap);
            na_shm_close(&g_shm);
            ExitProcess(0);
        } else if (cmd == NA_CMD_STEP) {
            uint32_t n = g_shm.slot->n_ticks ? g_shm.slot->n_ticks : 1u;
            g_current_action = g_shm.slot->actions[0];
            g_ticks_requested = n;
            g_ticks_remaining = n;
            g_step_t0 = t0;
            return; /* Yield back to demo_game.exe's real game loop! */
        } else if (cmd == NA_CMD_RESET_SEED || cmd == NA_CMD_RESET_FAST) {
            uint32_t seed = g_shm.slot->arg_u32 ? g_shm.slot->arg_u32 : 1337u;
            if (g_game) {
                /* Trigger the game's own 'R' reset path by setting seed-1 and pressing 'R' */
                g_game->seed = seed - 1u;
                g_press_reset_key = 1;
                g_current_action = 0u;
                g_ticks_requested = 1u;
                g_ticks_remaining = 1u;
                g_prev_score = 0;
                g_prev_hp = 3;
                g_step_t0 = t0;
                return;
            }
            g_shm.slot->status = NA_STATUS_ERR_FAILED;
        } else if (cmd == NA_CMD_SNAPSHOT_SAVE) {
            uint32_t bytes_tr = 0u, pages_tr = 0u;
            uint32_t sid = g_shm.slot->arg_u32;
            if (g_snap && na_snap_save(g_snap, sid, &bytes_tr, &pages_tr)) {
                g_shm.slot->snapshot_bytes = bytes_tr;
                g_shm.slot->dirty_pages = pages_tr;
                g_shm.slot->status = NA_STATUS_OK;
            } else {
                g_shm.slot->status = NA_STATUS_ERR_FAILED;
            }
            fill_observation(g_shm.slot);
            compute_parity_hash(g_shm.slot);
        } else if (cmd == NA_CMD_SNAPSHOT_RESTORE) {
            uint32_t dirty = 0u;
            uint32_t sid = g_shm.slot->arg_u32;
            if (g_snap && na_snap_restore(g_snap, sid, &dirty)) {
                g_shm.slot->dirty_pages = dirty;
                if (g_game) {
                    g_prev_score = g_game->score;
                    g_prev_hp = g_game->hp;
                }
                g_shm.slot->status = NA_STATUS_OK;
            } else {
                g_shm.slot->status = NA_STATUS_ERR_FAILED;
            }
            fill_observation(g_shm.slot);
            compute_parity_hash(g_shm.slot);
        } else if (cmd == NA_CMD_PARITY_HASH) {
            compute_parity_hash(g_shm.slot);
            g_shm.slot->status = NA_STATUS_OK;
        } else if (cmd == NA_CMD_NOP) {
            fill_observation(g_shm.slot);
            compute_parity_hash(g_shm.slot);
            g_shm.slot->status = NA_STATUS_OK;
        } else {
            g_shm.slot->status = NA_STATUS_ERR_UNSUPP;
        }

        QueryPerformanceCounter(&t1);
        g_shm.slot->qpc_delta = (uint64_t)(t1.QuadPart - t0.QuadPart);
        SetEvent(g_shm.h_ack);
    }
}

__declspec(dllexport) unsigned __cdecl NGRLBootstrap(void) {
    HMODULE exe = GetModuleHandleW(NULL);
    na_patch_iat_entry(exe, "KERNEL32.dll", "Sleep", (void *)hook_Sleep, (void **)&g_orig_sleep);
    na_patch_iat_entry(exe, "USER32.dll", "GetAsyncKeyState", (void *)hook_GetAsyncKeyState, (void **)&g_orig_get_key);
    return 0x4E47524Cu; /* "NGRL" */
}
