"""Generic Native Parity Verification Harness for any NativeEnvV1 adapter.

Compares identical seeds and deterministic action sequences between:
  - Stubbed headless accelerated worker (`use_stubs=True`)
  - Unstubbed reference execution (`use_stubs=False`, authentic timing/rendering)

Produces a structured ParityReport confirming bit-exact simulation equivalence.
"""
from __future__ import annotations

import time
from typing import Any, Callable, Sequence

import numpy as np

from .protocol import NativeEnvAdapter, ParityReport


class NativeParityHarness:
    """Runs identical seed + action trajectories on stubbed vs unstubbed NativeEnvV1 adapters."""

    def __init__(self, env_factory: Callable[[bool], NativeEnvAdapter]) -> None:
        self.env_factory = env_factory

    def verify(
        self,
        *,
        seed: int,
        action_sequence: Sequence[Any],
        repeat: int = 1,
        check_interval_steps: int = 10,
        obs_atol: float = 1e-6,
    ) -> ParityReport:
        if not action_sequence:
            raise ValueError("action_sequence must not be empty")

        stub_env = self.env_factory(True)
        ref_env = self.env_factory(False)
        game_id = getattr(stub_env, "game_id", "unknown")

        try:
            stub_reset = stub_env.reset(seeds=[seed], fast=False)
            ref_reset = ref_env.reset(seeds=[seed], fast=False)

            stub_h0 = stub_env.parity_hash(0)
            ref_h0 = ref_env.parity_hash(0)
            if stub_h0 != ref_h0:
                return ParityReport(
                    game_id=game_id,
                    seed=seed,
                    ticks_compared=0,
                    matched=False,
                    first_mismatch_tick=0,
                    mismatch_detail=f"initial state hash mismatch after reset(seed={seed})",
                    stubbed_hash=stub_h0,
                    reference_hash=ref_h0,
                )

            ticks_compared = 0
            stub_time_s = 0.0
            ref_time_s = 0.0
            checkpoints = 0
            last_stub_hash = stub_h0
            last_ref_hash = ref_h0

            for step_idx, act in enumerate(action_sequence, start=1):
                t0 = time.perf_counter()
                s_res = stub_env.step([act], repeat=repeat)
                stub_time_s += time.perf_counter() - t0

                t1 = time.perf_counter()
                r_res = ref_env.step([act], repeat=repeat)
                ref_time_s += time.perf_counter() - t1

                ticks_compared += int(s_res.executed_ticks)

                if int(s_res.executed_ticks) != int(r_res.executed_ticks):
                    return ParityReport(
                        game_id=game_id,
                        seed=seed,
                        ticks_compared=ticks_compared,
                        matched=False,
                        first_mismatch_tick=ticks_compared,
                        mismatch_detail=(
                            f"executed_ticks diverged at step {step_idx}: "
                            f"stub={s_res.executed_ticks} vs ref={r_res.executed_ticks}"
                        ),
                        stubbed_hash=stub_env.parity_hash(0),
                        reference_hash=ref_env.parity_hash(0),
                    )

                s_obs = np.asarray(s_res.observations, dtype=np.float32)
                r_obs = np.asarray(r_res.observations, dtype=np.float32)
                if s_obs.shape != r_obs.shape or not np.allclose(
                    s_obs, r_obs, atol=obs_atol, rtol=0.0
                ):
                    diff = (
                        float(np.max(np.abs(s_obs - r_obs)))
                        if s_obs.shape == r_obs.shape
                        else -1.0
                    )
                    return ParityReport(
                        game_id=game_id,
                        seed=seed,
                        ticks_compared=ticks_compared,
                        matched=False,
                        first_mismatch_tick=ticks_compared,
                        mismatch_detail=(
                            f"observation diverged at step {step_idx} (max_abs_diff={diff})"
                        ),
                        stubbed_hash=stub_env.parity_hash(0),
                        reference_hash=ref_env.parity_hash(0),
                    )

                if step_idx % check_interval_steps == 0 or step_idx == len(action_sequence):
                    last_stub_hash = stub_env.parity_hash(0)
                    last_ref_hash = ref_env.parity_hash(0)
                    checkpoints += 1
                    if last_stub_hash != last_ref_hash:
                        return ParityReport(
                            game_id=game_id,
                            seed=seed,
                            ticks_compared=ticks_compared,
                            matched=False,
                            first_mismatch_tick=ticks_compared,
                            mismatch_detail=(
                                f"parity_hash mismatch at step {step_idx} (tick {ticks_compared})"
                            ),
                            stubbed_hash=last_stub_hash,
                            reference_hash=last_ref_hash,
                        )

            return ParityReport(
                game_id=game_id,
                seed=seed,
                ticks_compared=ticks_compared,
                matched=True,
                first_mismatch_tick=None,
                mismatch_detail="",
                stubbed_hash=last_stub_hash,
                reference_hash=last_ref_hash,
                extra={
                    "steps_compared": len(action_sequence),
                    "repeat": repeat,
                    "hash_checkpoints": checkpoints,
                    "stubbed_step_s": round(stub_time_s, 4),
                    "reference_step_s": round(ref_time_s, 4),
                    "speedup_ratio": round(ref_time_s / max(stub_time_s, 1e-9), 2),
                    "stubbed_tps": round(ticks_compared / max(stub_time_s, 1e-9), 2),
                    "reference_tps": round(ticks_compared / max(ref_time_s, 1e-9), 2),
                    "reset_stub_ms": round(stub_reset.reset_ms, 3),
                    "reset_ref_ms": round(ref_reset.reset_ms, 3),
                },
            )
        finally:
            try:
                stub_env.close()
            finally:
                ref_env.close()
