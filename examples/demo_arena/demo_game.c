/* Standalone 32-bit x86 Demo Game ("Demo Arena").
 *
 * Intentionally contains ZERO RL code, ZERO shared-memory code, and ZERO
 * hooks. It behaves like an ordinary closed-source Win32 game:
 *   - Reads keyboard input via USER32!GetAsyncKeyState
 *   - Advances deterministic 2D player / chaser-enemy / coin physics
 *   - Updates both static global state (.data) and dynamic heap state (malloc)
 *   - Paces itself at ~60 Hz via KERNEL32!Sleep(16)
 *
 * native-game-rl attaches to a separate patched copy of the compiled .exe
 * without modifying or recompiling this source.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <math.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define ARENA_W      320.0f
#define ARENA_H      240.0f
#define NUM_ENEMIES  3
#define TRAIL_LEN    8192 /* 64 KiB heap buffer */

#define DEMO_MAGIC_LO 0x4F4D4544u /* "DEMO" */
#define DEMO_MAGIC_HI 0x4E455241u /* "AREN" */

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
    /* Heap-allocated ring buffer to prove CoW snapshots restore malloc heap too */
    float *trail_xy;
    uint32_t trail_head;
} DemoArenaState;

static DemoArenaState g_state;

static uint32_t lcg_next(uint32_t *s) {
    *s = (*s) * 1664525u + 1013904223u;
    return *s;
}

static float lcg_frand(uint32_t *s, float lo, float hi) {
    uint32_t r = (lcg_next(s) >> 8) & 0x00FFFFFFu;
    float u = (float)r / 16777216.0f;
    return lo + u * (hi - lo);
}

static void reset_world(uint32_t seed) {
    int i;
    float *trail = g_state.trail_xy;
    memset(&g_state, 0, sizeof(g_state));
    g_state.magic_lo = DEMO_MAGIC_LO;
    g_state.magic_hi = DEMO_MAGIC_HI;
    g_state.version = 1u;
    g_state.seed = seed ? seed : 1337u;
    g_state.rng = g_state.seed ^ 0x9E3779B9u;
    g_state.px = ARENA_W * 0.5f;
    g_state.py = ARENA_H * 0.5f;
    g_state.hp = 3;
    g_state.score = 0;
    g_state.game_over = 0;
    g_state.coin_x = lcg_frand(&g_state.rng, 32.0f, ARENA_W - 32.0f);
    g_state.coin_y = lcg_frand(&g_state.rng, 32.0f, ARENA_H - 32.0f);
    for (i = 0; i < NUM_ENEMIES; ++i) {
        float angle = (float)i * 2.0943951f;
        g_state.enemies[i].x = ARENA_W * 0.5f + cosf(angle) * 95.0f;
        g_state.enemies[i].y = ARENA_H * 0.5f + sinf(angle) * 75.0f;
        g_state.enemies[i].vx = 0.0f;
        g_state.enemies[i].vy = 0.0f;
    }
    if (!trail) {
        trail = (float *)calloc(TRAIL_LEN * 2, sizeof(float));
    } else {
        memset(trail, 0, TRAIL_LEN * 2 * sizeof(float));
    }
    g_state.trail_xy = trail;
    g_state.trail_head = 0u;
}

static void step_world(void) {
    float ax = 0.0f, ay = 0.0f;
    int i;

    if (GetAsyncKeyState('R') & 0x8000) {
        reset_world(g_state.seed + 1u);
        return;
    }
    if (g_state.game_over) {
        ++g_state.tick;
        return;
    }

    if (GetAsyncKeyState(VK_LEFT)  & 0x8000) ax -= 1.0f;
    if (GetAsyncKeyState(VK_RIGHT) & 0x8000) ax += 1.0f;
    if (GetAsyncKeyState(VK_UP)    & 0x8000) ay -= 1.0f;
    if (GetAsyncKeyState(VK_DOWN)  & 0x8000) ay += 1.0f;
    if (ax != 0.0f && ay != 0.0f) {
        ax *= 0.70710678f;
        ay *= 0.70710678f;
    }

    g_state.vx = g_state.vx * 0.75f + ax * 1.15f;
    g_state.vy = g_state.vy * 0.75f + ay * 1.15f;
    g_state.px += g_state.vx;
    g_state.py += g_state.vy;
    if (g_state.px < 12.0f) { g_state.px = 12.0f; g_state.vx = 0.0f; }
    if (g_state.px > ARENA_W - 12.0f) { g_state.px = ARENA_W - 12.0f; g_state.vx = 0.0f; }
    if (g_state.py < 12.0f) { g_state.py = 12.0f; g_state.vy = 0.0f; }
    if (g_state.py > ARENA_H - 12.0f) { g_state.py = ARENA_H - 12.0f; g_state.vy = 0.0f; }

    /* Record player trail into heap memory */
    if (g_state.trail_xy) {
        uint32_t idx = (g_state.trail_head % TRAIL_LEN) * 2u;
        g_state.trail_xy[idx] = g_state.px;
        g_state.trail_xy[idx + 1u] = g_state.py;
        ++g_state.trail_head;
    }

    /* Coin pickup check */
    {
        float cdx = g_state.px - g_state.coin_x;
        float cdy = g_state.py - g_state.coin_y;
        if (cdx * cdx + cdy * cdy < 16.0f * 16.0f) {
            g_state.score += 10;
            g_state.coin_x = lcg_frand(&g_state.rng, 24.0f, ARENA_W - 24.0f);
            g_state.coin_y = lcg_frand(&g_state.rng, 24.0f, ARENA_H - 24.0f);
        }
    }

    /* Chaser enemies with mild deterministic jitter */
    for (i = 0; i < NUM_ENEMIES; ++i) {
        DemoEnemy *e = &g_state.enemies[i];
        float dx = g_state.px - e->x;
        float dy = g_state.py - e->y;
        float dist = sqrtf(dx * dx + dy * dy) + 1e-4f;
        float spd = 1.45f + 0.25f * (float)i;
        float jx = lcg_frand(&g_state.rng, -0.15f, 0.15f);
        float jy = lcg_frand(&g_state.rng, -0.15f, 0.15f);
        e->vx = e->vx * 0.80f + (dx / dist) * spd * 0.20f + jx;
        e->vy = e->vy * 0.80f + (dy / dist) * spd * 0.20f + jy;
        e->x += e->vx;
        e->y += e->vy;
        if (e->x < 10.0f) e->x = 10.0f;
        if (e->x > ARENA_W - 10.0f) e->x = ARENA_W - 10.0f;
        if (e->y < 10.0f) e->y = 10.0f;
        if (e->y > ARENA_H - 10.0f) e->y = ARENA_H - 10.0f;

        if (dist < 14.0f) {
            --g_state.hp;
            /* Knock enemy back to edge so player gets breathing room */
            e->x = (i % 2 == 0) ? 16.0f : (ARENA_W - 16.0f);
            e->y = (i == 1) ? 16.0f : (ARENA_H - 16.0f);
            if (g_state.hp <= 0) {
                g_state.hp = 0;
                g_state.game_over = 1;
                break;
            }
        }
    }

    ++g_state.tick;
}

int main(void) {
    reset_world(1337u);
    for (;;) {
        if (GetAsyncKeyState(VK_ESCAPE) & 0x8000) {
            break;
        }
        step_world();
        Sleep(16); /* ~60 Hz frame limiter */
    }
    free(g_state.trail_xy);
    return 0;
}
