"""End-to-end runnable demo of native-game-rl on a compiled 32-bit x86 game.

Run:
    python examples/demo_arena/run_demo.py

What this script does (zero source edits to demo_game.c):
  1. Compiles `demo_game.c` into a standalone 32-bit Windows .exe (60 Hz Sleep loop).
  2. Compiles the thin `demo_worker_dll.c` adapter against `native_game_rl/c_headers/`.
  3. Runs automated static binary discovery (`discover_binary`) on `demo_game.exe`.
  4. Patches a SEPARATE copy of `demo_game.exe` via `patch_pe_for_worker`.
  5. Boots 4 parallel isolated workers over Win32 Shared Memory (`GenericAsyncShmPool`)
     and benchmarks aggregate headless throughput (`ticks/s`).
  6. Demonstrates real-time Lookahead Search via sub-millisecond VEH Copy-on-Write
     snapshots (`snapshot_save` -> simulate 5 candidate futures -> `snapshot_restore`
     bit-exact -> execute safest move).
  7. Runs `NativeParityHarness` (`use_stubs=True` vs authentic `Sleep(16)` reference)
     confirming 100% bit-exact 128-bit state parity.
"""
from __future__ import annotations

from pathlib import Path
import sys
import time

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from native_game_rl import (  # noqa: E402
    CMD_RESET_SEED,
    CMD_STEP,
    NATIVE_ENV_CONTRACT_VERSION,
    GenericAsyncShmPool,
    NativeParityHarness,
    ResetResult,
    SnapshotHandle,
    StepResult,
    compile_x86_dll,
    compile_x86_exe,
    discover_binary,
    patch_pe_for_worker,
    stage_isolated_workers,
)

DEMO_DIR = Path(__file__).resolve().parent


class DemoArenaEnv:
    """Thin NativeEnvV1 Python adapter over GenericAsyncShmPool."""

    contract_version = NATIVE_ENV_CONTRACT_VERSION
    game_id = "demo_arena_x86"

    def __init__(
        self,
        patched_exe: Path,
        worker_dll: Path,
        workers_root: Path,
        *,
        num_workers: int = 1,
        use_stubs: bool = True,
    ) -> None:
        self.num_workers = num_workers
        self.use_stubs = use_stubs
        roots = stage_isolated_workers(
            patched_exe, worker_dll, workers_root, num_workers, exe_name="demo_game.exe"
        )
        self.pool = GenericAsyncShmPool(roots, "demo_game.exe", use_stubs=use_stubs)
        self.pool.start_all()

    def metadata(self) -> dict:
        return {"game_id": self.game_id, "use_stubs": self.use_stubs}

    def reset(self, *, seeds: list[int] | None = None, fast: bool = True) -> ResetResult:
        seed_list = seeds if seeds is not None else [1337 + i for i in range(self.num_workers)]
        dt, states = self.pool.run_all_sync(CMD_RESET_SEED, args_per_worker=seed_list)
        return ResetResult(
            observations=[s.obs for s in states],
            reset_ms=dt * 1000.0,
            seed=seed_list[0],
        )

    def step(self, actions, *, repeat: int = 1) -> StepResult:
        acts = [[int(a[0]) if isinstance(a, (list, tuple)) else int(a)] for a in actions]
        _, states = self.pool.run_all_sync(CMD_STEP, n_ticks=repeat, actions_per_worker=acts)
        return StepResult(
            observations=[s.obs for s in states],
            rewards=[s.reward for s in states],
            terminated=[s.terminated for s in states],
            truncated=[s.truncated for s in states],
            executed_ticks=states[0].executed_ticks,
        )

    def observe(self):
        return [s.obs for s in self.pool.observe_all()]

    def snapshot(self, worker_id: int = 0) -> SnapshotHandle:
        _, st = self.pool.snapshot_save(worker_id, slot_id=0)
        return SnapshotHandle(
            worker_id=worker_id,
            snapshot_id=0,
            byte_size=st.snapshot_bytes,
            dirty_pages=st.dirty_pages,
        )

    def restore(self, handle: SnapshotHandle) -> ResetResult:
        dt, st = self.pool.snapshot_restore(handle.worker_id, slot_id=handle.snapshot_id)
        return ResetResult(
            observations=[st.obs],
            reset_ms=dt * 1000.0,
            info={"dirty_pages": st.dirty_pages},
        )

    def parity_hash(self, worker_id: int = 0) -> str:
        return self.pool.parity_hash(worker_id).parity_hash

    def close(self) -> None:
        self.pool.close()


def main() -> int:
    build_dir = DEMO_DIR / "_demo_build"
    build_dir.mkdir(parents=True, exist_ok=True)

    print("[1/5] Compiling unmodified 32-bit x86 demo_game.exe and thin ngrl_worker.dll...")
    orig_exe = compile_x86_exe([DEMO_DIR / "demo_game.c"], build_dir / "demo_game.exe", build_dir=build_dir)
    worker_dll = compile_x86_dll(
        [DEMO_DIR / "demo_worker_dll.c"], build_dir / "ngrl_worker.dll", build_dir=build_dir
    )

    print("[2/5] Running blind PE32 static discovery on demo_game.exe...")
    manifest = discover_binary(orig_exe)
    draft = manifest.draft_adapter_manifest
    print(
        f"      machine={manifest.binary_info['machine']} "
        f"funcs={manifest.function_stats['recovered_functions']} "
        f"framelimiters={draft['framelimiter_apis_detected']} "
        f"inputs={[i['symbol'] for i in manifest.import_categories.get('input', [])]}"
    )

    print("[3/5] Patching a separate copy of demo_game.exe (original untouched)...")
    patched_exe = build_dir / "demo_game.patched.exe"
    report = patch_pe_for_worker(orig_exe, patched_exe, disable_aslr=True)
    print(
        f"      oep={report['original_entrypoint_rva']} -> bootstrap={report['bootstrap_entrypoint_rva']} "
        f"(aslr_cleared={report['aslr_cleared']})"
    )

    print("[4/5] Benchmarking 4 parallel headless SHM workers + real-time CoW Lookahead...")
    roots = stage_isolated_workers(
        patched_exe, worker_dll, build_dir / "workers_4", 4, exe_name="demo_game.exe"
    )
    with GenericAsyncShmPool(roots, "demo_game.exe", use_stubs=True) as pool:
        boot_s = pool.start_all()
        pool.run_all_sync(CMD_RESET_SEED, args_per_worker=[101, 202, 303, 404])
        bench = pool.step_async_duration(
            2.0,
            repeat=4,
            action_fn=lambda w, s: ((w + s) % 9,),
        )
        print(
            f"      boot={boot_s*1000:.0f} ms | 4 workers aggregate = {bench['aggregate_tps']:,.0f} ticks/s "
            f"({bench['decisions_per_s']:,.0f} decisions/s, {bench['total_resets']} auto-resets)"
        )

        # Demonstrate real-time Lookahead Search via VEH CoW snapshot/restore on worker 0
        _, s_base = pool.run_one(0, CMD_RESET_SEED, arg_u32=777)
        _, s_snap = pool.snapshot_save(0, slot_id=0)
        h_before = s_snap.parity_hash
        restore_ms = []
        best_act = 0
        best_val = -1e9
        for cand_act in (0, 1, 2, 3, 4):
            _, s_fut = pool.run_one(0, CMD_STEP, n_ticks=25, actions=(cand_act,))
            # Score future: stay healthy, collect coins, keep distance from closest enemy
            px, py = float(s_fut.obs[0]), float(s_fut.obs[1])
            min_ed = min(
                np.hypot(px - float(s_fut.obs[8 + i * 2]), py - float(s_fut.obs[9 + i * 2]))
                for i in range(3)
            )
            val = float(s_fut.obs[7]) + float(s_fut.obs[6]) * 10.0 + min_ed
            if val > best_val:
                best_val = val
                best_act = cand_act
            t_r, s_rest = pool.snapshot_restore(0, slot_id=0)
            assert s_rest.parity_hash == h_before, "CoW restore must be 100% bit-exact!"
            restore_ms.append(t_r * 1000.0)
        print(
            f"      CoW Lookahead (5 futures x 25 ticks): best_action={best_act}, "
            f"avg_restore={np.mean(restore_ms):.3f} ms (dirty_pages={s_rest.dirty_pages}, "
            f"tracked={s_snap.snapshot_bytes // 1024} KiB, bit-exact hash={h_before[:16]}...)"
        )

    print("[5/5] Verifying 100% bit-exact parity (headless stubbed vs authentic Sleep(16) ref)...")
    actions = [(i % 9) for i in range(20)]
    t0 = time.perf_counter()
    parity = NativeParityHarness(
        lambda use_stubs: DemoArenaEnv(
            patched_exe,
            worker_dll,
            build_dir / ("parity_stub" if use_stubs else "parity_ref"),
            num_workers=1,
            use_stubs=use_stubs,
        )
    ).verify(seed=2026, action_sequence=actions, repeat=2, check_interval_steps=5)
    assert parity.matched, f"Parity mismatch: {parity}"
    print(
        f"      PARITY MATCHED ({parity.ticks_compared} ticks, hash={parity.stubbed_hash[:16]}...) | "
        f"headless={parity.extra['stubbed_tps']:,.0f} T/s vs ref={parity.extra['reference_tps']:.1f} T/s "
        f"({parity.extra['speedup_ratio']:.0f}x speedup in {time.perf_counter()-t0:.2f}s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
