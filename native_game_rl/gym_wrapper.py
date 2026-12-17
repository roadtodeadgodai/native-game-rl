"""Optional thin Gymnasium-compatible wrapper around any NativeEnvAdapter."""
from __future__ import annotations

from typing import Any

import numpy as np

from .protocol import NativeEnvAdapter, SnapshotHandle


class NativeGymWrapper:
    """Wraps a single-worker NativeEnvAdapter with a standard Gymnasium-like API.

    Works with or without `gymnasium` installed (exposes `.reset()`, `.step()`,
    `.snapshot()`, `.restore()`, `.close()`, and standard numpy arrays).
    """

    def __init__(
        self,
        adapter: NativeEnvAdapter,
        *,
        action_repeat: int = 1,
        obs_shape: tuple[int, ...] | None = None,
        num_actions: int | None = None,
    ) -> None:
        self.adapter = adapter
        self.action_repeat = max(1, int(action_repeat))
        self._last_obs: np.ndarray | None = None

        # Populate optional gymnasium spaces if installed and dimensions given
        self.observation_space = None
        self.action_space = None
        try:
            import gymnasium as gym

            if obs_shape is not None:
                self.observation_space = gym.spaces.Box(
                    low=-np.inf, high=np.inf, shape=obs_shape, dtype=np.float32
                )
            if num_actions is not None:
                self.action_space = gym.spaces.Discrete(num_actions)
        except ImportError:
            pass

    def reset(
        self,
        *,
        seed: int | None = None,
        options: dict[str, Any] | None = None,
    ) -> tuple[np.ndarray, dict[str, Any]]:
        fast = bool((options or {}).get("fast", True))
        seeds = [int(seed)] if seed is not None else None
        res = self.adapter.reset(seeds=seeds, fast=fast)
        obs = np.asarray(res.observations[0], dtype=np.float32)
        self._last_obs = obs
        info = dict(res.info)
        info["reset_ms"] = res.reset_ms
        if res.seed is not None:
            info["seed"] = res.seed
        return obs, info

    def step(self, action: Any) -> tuple[np.ndarray, float, bool, bool, dict[str, Any]]:
        act_payload = action if isinstance(action, (list, tuple)) else [int(action)]
        res = self.adapter.step([act_payload], repeat=self.action_repeat)
        obs = np.asarray(res.observations[0], dtype=np.float32)
        self._last_obs = obs
        reward = float(res.rewards[0])
        terminated = bool(res.terminated[0])
        truncated = bool(res.truncated[0])
        info = dict(res.info)
        info["executed_ticks"] = int(res.executed_ticks)
        return obs, reward, terminated, truncated, info

    def snapshot(self) -> SnapshotHandle:
        return self.adapter.snapshot(0)

    def restore(self, handle: SnapshotHandle) -> np.ndarray:
        res = self.adapter.restore(handle)
        obs = np.asarray(res.observations[0], dtype=np.float32)
        self._last_obs = obs
        return obs

    def parity_hash(self) -> str:
        return self.adapter.parity_hash(0)

    def close(self) -> None:
        self.adapter.close()
