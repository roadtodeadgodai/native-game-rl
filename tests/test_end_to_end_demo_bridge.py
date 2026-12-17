"""Full end-to-end integration test of the Demo Arena native bridge.

Exercises:
  1. Compiling unmodified `demo_game.c` + thin `demo_worker_dll.c`
  2. PE32 pre-entry injection onto a separate copy
  3. 2-worker parallel Win32 SHM stepping + auto-reset
  4. In-process VEH Copy-on-Write snapshot/restore bit-exact rollback (including heap)
  5. NativeGymWrapper API
  6. NativeParityHarness (stubbed headless vs authentic Sleep(16) reference)
"""
from __future__ import annotations

from pathlib import Path

import numpy as np

from native_game_rl import (
    CMD_RESET_SEED,
    CMD_STEP,
    GenericAsyncShmPool,
    NativeGymWrapper,
    NativeParityHarness,
    compile_x86_dll,
    compile_x86_exe,
    patch_pe_for_worker,
    stage_isolated_workers,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = REPO_ROOT / "examples" / "demo_arena"


def test_end_to_end_demo_bridge_shm_cow_and_parity(tmp_path: Path) -> None:
    orig_exe = compile_x86_exe([DEMO_DIR / "demo_game.c"], tmp_path / "demo_game.exe", build_dir=tmp_path)
    worker_dll = compile_x86_dll(
        [DEMO_DIR / "demo_worker_dll.c"], tmp_path / "ngrl_worker.dll", build_dir=tmp_path
    )
    patched_exe = tmp_path / "demo_game.patched.exe"
    patch_pe_for_worker(orig_exe, patched_exe, disable_aslr=True)

    # 1. Multi-worker SHM + CoW snapshot/restore bit-exactness
    roots = stage_isolated_workers(
        patched_exe, worker_dll, tmp_path / "w2", 2, exe_name="demo_game.exe"
    )
    with GenericAsyncShmPool(roots, "demo_game.exe", use_stubs=True) as pool:
        pool.start_all()
        pool.run_all_sync(CMD_RESET_SEED, args_per_worker=[42, 99])
        bench = pool.step_async_duration(0.5, repeat=4, action_fn=lambda w, s: ((w + s) % 9,))
        assert bench["aggregate_tps"] > 5000.0
        assert bench["total_ticks"] > 2000

        # Snapshot -> diverge along two different trajectories -> verify bit-exact restore
        pool.run_one(0, CMD_RESET_SEED, arg_u32=777)
        _, snap = pool.snapshot_save(0, slot_id=0)
        h0 = snap.parity_hash
        obs0 = snap.obs.copy()

        _, fut_a = pool.run_one(0, CMD_STEP, n_ticks=20, actions=(1,))
        assert not np.allclose(fut_a.obs, obs0)

        _, rest_a = pool.snapshot_restore(0, slot_id=0)
        assert rest_a.parity_hash == h0
        assert np.allclose(rest_a.obs, obs0, atol=0.0)

        _, fut_b = pool.run_one(0, CMD_STEP, n_ticks=20, actions=(3,))
        assert not np.allclose(fut_b.obs, fut_a.obs)

        _, rest_b = pool.snapshot_restore(0, slot_id=0)
        assert rest_b.parity_hash == h0

    # 2. NativeGymWrapper + NativeParityHarness (stubbed vs Sleep(16) reference)
    import sys

    if str(DEMO_DIR) not in sys.path:
        sys.path.insert(0, str(DEMO_DIR))
    from run_demo import DemoArenaEnv

    gym_env = NativeGymWrapper(
        DemoArenaEnv(patched_exe, worker_dll, tmp_path / "gym_w", num_workers=1, use_stubs=True),
        action_repeat=4,
        obs_shape=(14,),
        num_actions=9,
    )
    try:
        obs, info = gym_env.reset(seed=123)
        assert obs.shape == (14,)
        handle = gym_env.snapshot()
        h_gym = gym_env.parity_hash()
        obs1, rew, term, trunc, sinfo = gym_env.step(3)
        assert obs1.shape == (14,)
        assert sinfo["executed_ticks"] == 4
        obs_rest = gym_env.restore(handle)
        assert np.allclose(obs_rest, obs, atol=0.0)
        assert gym_env.parity_hash() == h_gym
    finally:
        gym_env.close()

    report = NativeParityHarness(
        lambda use_stubs: DemoArenaEnv(
            patched_exe,
            worker_dll,
            tmp_path / ("p_stub" if use_stubs else "p_ref"),
            num_workers=1,
            use_stubs=use_stubs,
        )
    ).verify(seed=2026, action_sequence=[0, 1, 2, 3, 4, 5, 6, 7, 8, 1], repeat=2, check_interval_steps=5)
    assert report.matched is True
    assert report.ticks_compared == 20
    assert report.stubbed_hash == report.reference_hash
