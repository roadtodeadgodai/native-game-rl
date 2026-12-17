"""Verification of the in-process VEH Copy-on-Write Dirty-Page Snapshot Engine.

Compiles a standalone 32-bit x86 binary that exercises `dirty_snapshot.h` on:
  1. Static .data/.bss global arrays (256 KiB)
  2. Dynamic `calloc` heap-allocated structures (512 KiB)
  3. 150 consecutive save -> mutate sparse pages -> bit-exact restore cycles
  4. Multi-slot branching (slot 0 -> branch A -> slot 1 -> branch B -> restore 0 -> restore 1)
  5. Restore latency measurement (< 5 ms average, O(dirty_pages) scaling)
"""
from __future__ import annotations

import json
from pathlib import Path
import subprocess

from native_game_rl import compile_x86_exe

HARNESS_C = r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "dirty_snapshot.h"

#define STATIC_INTS (64 * 1024)   /* 256 KiB in .bss/.data */
#define HEAP_INTS   (128 * 1024)  /* 512 KiB on UCRT malloc heap */

static volatile uint32_t g_static_state[STATIC_INTS];
static volatile uint32_t g_tick = 0;

static uint64_t hash_state(const volatile uint32_t *s, const uint32_t *h) {
    uint64_t acc = 0xcbf29ce484222325ULL;
    size_t i;
    acc ^= (uint64_t)g_tick;
    acc *= 0x100000001b3ULL;
    for (i = 0; i < STATIC_INTS; i += 17) {
        acc ^= (uint64_t)s[i];
        acc *= 0x100000001b3ULL;
    }
    for (i = 0; i < HEAP_INTS; i += 19) {
        acc ^= (uint64_t)h[i];
        acc *= 0x100000001b3ULL;
    }
    return acc;
}

int main(void) {
    NaDirtySnapshotEngine *eng = na_snap_alloc_engine();
    uint32_t *heap_buf = (uint32_t *)calloc(HEAP_INTS, sizeof(uint32_t));
    LARGE_INTEGER freq, t0, t1;
    uint32_t bytes_tracked = 0, pages_tracked = 0, dirty_restored = 0;
    uint64_t h_base, h_after_mut, h_restored, h_branch_a;
    double sum_ms = 0.0, max_ms = 0.0;
    uint32_t sum_dirty = 0;
    int cyc, i;

    if (!eng || !heap_buf) return 2;
    QueryPerformanceFrequency(&freq);

    for (i = 0; i < STATIC_INTS; ++i) g_static_state[i] = (uint32_t)(i * 2654435761u);
    for (i = 0; i < HEAP_INTS; ++i) heap_buf[i] = (uint32_t)(i * 2246822519u ^ 0xDEADBEEFu);
    g_tick = 100u;

    if (!na_snap_init(eng, NA_SNAP_TRACK_DEFAULT)) return 3;
    if (!na_snap_save(eng, 0u, &bytes_tracked, &pages_tracked)) return 4;
    h_base = hash_state(g_static_state, heap_buf);

    for (cyc = 0; cyc < 150; ++cyc) {
        g_tick += 17u + (uint32_t)cyc;
        g_static_state[0] ^= 0x12345678u + (uint32_t)cyc;
        g_static_state[15000] = 0xCAFEBABEu ^ (uint32_t)cyc;
        g_static_state[60000] += 999u;
        heap_buf[0] ^= 0xABCDEF01u;
        heap_buf[40000] = 0x55AA55AAu + (uint32_t)cyc;
        heap_buf[120000] -= 42u;

        h_after_mut = hash_state(g_static_state, heap_buf);
        if (h_after_mut == h_base) return 5;

        QueryPerformanceCounter(&t0);
        if (!na_snap_restore(eng, 0u, &dirty_restored)) return 6;
        QueryPerformanceCounter(&t1);

        {
            double ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
            sum_ms += ms;
            if (ms > max_ms) max_ms = ms;
            sum_dirty += dirty_restored;
        }

        h_restored = hash_state(g_static_state, heap_buf);
        if (h_restored != h_base || g_tick != 100u ||
            g_static_state[15000] != (uint32_t)(15000u * 2654435761u) ||
            heap_buf[40000] != (uint32_t)(40000u * 2246822519u ^ 0xDEADBEEFu)) {
            return 7;
        }
    }

    g_tick = 777u;
    g_static_state[2048] = 0x11223344u;
    heap_buf[8192] = 0x99887766u;
    h_branch_a = hash_state(g_static_state, heap_buf);
    if (!na_snap_save(eng, 1u, NULL, NULL)) return 8;

    g_tick = 9999u;
    g_static_state[2048] = 0xFFFFFFFFu;
    heap_buf[8192] = 0x00000000u;

    if (!na_snap_restore(eng, 0u, &dirty_restored) || hash_state(g_static_state, heap_buf) != h_base || g_tick != 100u) return 9;
    if (!na_snap_restore(eng, 1u, &dirty_restored) || hash_state(g_static_state, heap_buf) != h_branch_a || g_tick != 777u) return 10;

    printf(
        "{\"ok\": true, \"cycles\": 150, \"pages_tracked\": %u, \"exe_data_pages\": %u, "
        "\"private_heap_pages\": %u, \"bytes_tracked\": %u, \"avg_dirty_pages\": %.2f, "
        "\"avg_restore_ms\": %.4f, \"max_restore_ms\": %.4f, \"total_write_faults\": %u, "
        "\"multi_slot_branching\": true}\n",
        pages_tracked, eng->exe_data_pages, eng->private_heap_pages, bytes_tracked,
        (double)sum_dirty / 150.0, sum_ms / 150.0, max_ms, eng->total_write_faults
    );

    na_snap_free_engine(eng);
    free(heap_buf);
    return 0;
}
"""


def test_dirty_page_snapshot_bit_exact_and_fast(tmp_path: Path) -> None:
    src = tmp_path / "dirty_snap_test.c"
    src.write_text(HARNESS_C, encoding="ascii")
    exe = compile_x86_exe([src], tmp_path / "dirty_snap_test.exe", build_dir=tmp_path)

    run = subprocess.run([str(exe)], cwd=tmp_path, capture_output=True, text=True, timeout=30)
    assert run.returncode == 0, f"harness failed rc={run.returncode}:\n{run.stdout}\n{run.stderr}"

    data = json.loads(run.stdout.strip().splitlines()[-1])
    assert data["ok"] is True
    assert data["cycles"] == 150
    assert data["multi_slot_branching"] is True
    assert data["exe_data_pages"] >= 64
    assert data["private_heap_pages"] >= 128
    assert data["avg_dirty_pages"] <= 16.0
    assert data["avg_restore_ms"] < 5.0
    assert data["max_restore_ms"] < 10.0
