"""Generic non-lockstep asynchronous SHM worker pool implementing the NativeEnvV1 binary protocol.

Uses Win32 FileMapping + Auto-Reset REQ/ACK Events + HIGH_PRIORITY_CLASS + EcoQoS opt-out
+ WaitForMultipleObjects(bWaitAll=FALSE), completely decoupled from any specific game.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import ctypes as C
from ctypes import wintypes as W
from dataclasses import dataclass
import mmap
import os
from pathlib import Path
import struct
import subprocess
import time
from typing import Callable, Sequence

import numpy as np

from .protocol import (
    CMD_EXIT,
    CMD_NOP,
    CMD_PARITY_HASH,
    CMD_RESET_FAST,
    CMD_SNAPSHOT_RESTORE,
    CMD_SNAPSHOT_SAVE,
    CMD_STEP,
)

NA_SHM_SLOT_BYTES = 4096
NA_SHM_MAX_ACTIONS = 8
NA_SHM_MAX_OBS = 64
NA_SHM_PROTOCOL_MAGIC = 0x4E415631  # "NAV1"

# Exact struct layout matching NaShmSlot in c_headers/shm_worker_core.h
_REQ_FMT = "<14I"          # offset 0..55 (56 bytes)
_RESP_FMT = "<6IfI4Q2I"    # offset 56..127 (72 bytes)
_OBS_FMT = "<64f"          # offset 128..383 (256 bytes)
_TEXT_OFFSET = 384
_TEXT_BYTES = 64

assert struct.calcsize(_REQ_FMT) == 56
assert struct.calcsize(_RESP_FMT) == 72
assert struct.calcsize(_OBS_FMT) == 256


@dataclass(frozen=True)
class WorkerSlotState:
    worker_id: int
    status: int
    executed_ticks: int
    dirty_pages: int
    snapshot_bytes: int
    terminated: bool
    truncated: bool
    reward: float
    obs: np.ndarray
    qpc_delta: int
    qpc_freq: int
    parity_hash: str
    frame_counter: int
    episode_seed: int

    @property
    def worker_ms(self) -> float:
        return (self.qpc_delta * 1000.0 / self.qpc_freq) if self.qpc_freq else 0.0


class GenericAsyncShmPool:
    """Host-side coordinator for N isolated native Windows worker processes over shared memory."""

    def __init__(
        self,
        worker_roots: Sequence[Path | str],
        exe_name: str,
        *,
        use_stubs: bool = True,
        destroy_gl: bool = True,
        pin_cores: bool = False,
        core_order: Sequence[int] | None = None,
        extra_env: dict[str, str] | None = None,
        boot_timeout_s: float = 60.0,
    ) -> None:
        if not worker_roots:
            raise ValueError("worker_roots must not be empty")
        self.roots = [Path(r).resolve() for r in worker_roots]
        self.n = len(self.roots)
        self.exe_name = exe_name
        self.use_stubs = use_stubs
        self.destroy_gl = destroy_gl
        self.pin_cores = pin_cores
        if core_order is not None:
            self.core_order = tuple(core_order)
        else:
            n_cpu = max(1, os.cpu_count() or 4)
            self.core_order = tuple(range(n_cpu))
        self.extra_env = dict(extra_env or {})
        self.boot_timeout_s = boot_timeout_s

        self.tag = f"NGRL_{os.getpid()}_{time.perf_counter_ns() % 10_000_000}"
        self.shm_name = f"Local\\{self.tag}_SHM"
        self.mm = mmap.mmap(-1, self.n * NA_SHM_SLOT_BYTES, tagname=self.shm_name)

        k32 = C.windll.kernel32
        k32.CreateEventW.argtypes = [C.c_void_p, W.BOOL, W.BOOL, W.LPCWSTR]
        k32.CreateEventW.restype = W.HANDLE
        k32.SetEvent.argtypes = [W.HANDLE]
        k32.SetEvent.restype = W.BOOL
        k32.WaitForSingleObject.argtypes = [W.HANDLE, W.DWORD]
        k32.WaitForSingleObject.restype = W.DWORD
        k32.WaitForMultipleObjects.argtypes = [W.DWORD, C.c_void_p, W.BOOL, W.DWORD]
        k32.WaitForMultipleObjects.restype = W.DWORD
        k32.CloseHandle.argtypes = [W.HANDLE]
        k32.CloseHandle.restype = W.BOOL
        self.k32 = k32

        self.req_names: list[str] = []
        self.ack_names: list[str] = []
        self.req_evs: list[int] = []
        self.ack_evs: list[int] = []
        self.procs: list[subprocess.Popen | None] = [None] * self.n
        self._closed = False

        for i in range(self.n):
            rn = f"Local\\{self.tag}_REQ_{i}"
            an = f"Local\\{self.tag}_ACK_{i}"
            self.req_names.append(rn)
            self.ack_names.append(an)
            self.req_evs.append(k32.CreateEventW(None, False, False, rn))
            self.ack_evs.append(k32.CreateEventW(None, False, False, an))

    def __enter__(self) -> "GenericAsyncShmPool":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def start_all(self, max_concurrent_starts: int = 4) -> float:
        """Launch all N worker processes and wait until each signals NA_STATUS_READY."""
        t0 = time.perf_counter()

        def boot_one(i: int) -> None:
            w = self.roots[i]
            env = dict(os.environ)
            env.update(
                {
                    "USERPROFILE": str(w),
                    "APPDATA": str(w / "AppData/Roaming"),
                    "LOCALAPPDATA": str(w / "AppData/Local"),
                    "TEMP": str(w / "Temp"),
                    "TMP": str(w / "Temp"),
                    "NGRL_WORKER_ROOT": str(w),
                    "NA_SHM_NAME": self.shm_name,
                    "NA_REQ_EVENT": self.req_names[i],
                    "NA_ACK_EVENT": self.ack_names[i],
                    "NA_SLOT_INDEX": str(i),
                    "NA_USE_STUBS": "1" if self.use_stubs else "0",
                    "NA_DESTROY_GL": "1" if self.destroy_gl else "0",
                }
            )
            if self.pin_cores and self.core_order:
                env["NA_WORKER_CORE"] = str(self.core_order[i % len(self.core_order)])
            env.update(self.extra_env)

            log_path = w / "worker_stdout.log"
            log_file = open(log_path, "wb")
            try:
                p = subprocess.Popen(
                    [str(w / self.exe_name)],
                    cwd=w,
                    env=env,
                    stdout=log_file,
                    stderr=subprocess.STDOUT,
                    creationflags=0x08000000 | 0x00000080,  # CREATE_NO_WINDOW | HIGH_PRIORITY_CLASS
                )
                self.procs[i] = p
                deadline = time.perf_counter() + self.boot_timeout_s
                while time.perf_counter() < deadline:
                    r = self.k32.WaitForSingleObject(self.ack_evs[i], 100)
                    if r == 0:
                        return
                    rc = p.poll()
                    if rc is not None:
                        log_file.flush()
                        txt = log_path.read_text(errors="replace")[-1500:]
                        raise RuntimeError(f"worker {i} exited early rc={rc}:\n{txt}")
                log_file.flush()
                txt = log_path.read_text(errors="replace")[-1500:]
                raise RuntimeError(f"worker {i} timed out waiting for READY:\n{txt}")
            finally:
                log_file.close()

        with ThreadPoolExecutor(max_workers=min(max_concurrent_starts, self.n)) as ex:
            list(ex.map(boot_one, range(self.n)))
        return time.perf_counter() - t0

    def _write_request(
        self,
        worker_id: int,
        cmd: int,
        *,
        n_ticks: int = 0,
        actions: Sequence[int] = (),
        arg_u32: int = 0,
        arg2_u32: int = 0,
        text: str = "",
    ) -> None:
        off = worker_id * NA_SHM_SLOT_BYTES
        act_buf = [0] * NA_SHM_MAX_ACTIONS
        n_act = min(len(actions), NA_SHM_MAX_ACTIONS)
        for k in range(n_act):
            act_buf[k] = int(actions[k]) & 0xFFFFFFFF
        struct.pack_into(
            _REQ_FMT,
            self.mm,
            off,
            NA_SHM_PROTOCOL_MAGIC,
            cmd,
            int(n_ticks) & 0xFFFFFFFF,
            n_act,
            *act_buf,
            int(arg_u32) & 0xFFFFFFFF,
            int(arg2_u32) & 0xFFFFFFFF,
        )
        if text:
            raw = text.encode("ascii", errors="ignore")[: _TEXT_BYTES - 1] + b"\x00"
            self.mm[off + _TEXT_OFFSET : off + _TEXT_OFFSET + len(raw)] = raw

    def read_slot(self, worker_id: int) -> WorkerSlotState:
        off = worker_id * NA_SHM_SLOT_BYTES
        (
            status,
            executed_ticks,
            dirty_pages,
            snapshot_bytes,
            terminated,
            truncated,
            reward,
            obs_count,
            qpc_delta,
            qpc_freq,
            hash_lo,
            hash_hi,
            frame_counter,
            episode_seed,
        ) = struct.unpack_from(_RESP_FMT, self.mm, off + 56)
        n_obs = min(int(obs_count), NA_SHM_MAX_OBS)
        obs = np.frombuffer(self.mm, dtype="<f4", count=n_obs, offset=off + 128).copy()
        return WorkerSlotState(
            worker_id=worker_id,
            status=int(status),
            executed_ticks=int(executed_ticks),
            dirty_pages=int(dirty_pages),
            snapshot_bytes=int(snapshot_bytes),
            terminated=bool(terminated),
            truncated=bool(truncated),
            reward=float(reward),
            obs=obs,
            qpc_delta=int(qpc_delta),
            qpc_freq=int(qpc_freq),
            parity_hash=f"{hash_hi:016x}{hash_lo:016x}",
            frame_counter=int(frame_counter),
            episode_seed=int(episode_seed),
        )

    def run_one(
        self,
        worker_id: int,
        cmd: int,
        *,
        n_ticks: int = 0,
        actions: Sequence[int] = (),
        arg_u32: int = 0,
        arg2_u32: int = 0,
        text: str = "",
        timeout_ms: int = 60000,
    ) -> tuple[float, WorkerSlotState]:
        self._write_request(
            worker_id,
            cmd,
            n_ticks=n_ticks,
            actions=actions,
            arg_u32=arg_u32,
            arg2_u32=arg2_u32,
            text=text,
        )
        t0 = time.perf_counter()
        self.k32.SetEvent(self.req_evs[worker_id])
        r = self.k32.WaitForSingleObject(self.ack_evs[worker_id], timeout_ms)
        elapsed = time.perf_counter() - t0
        if r != 0:
            raise RuntimeError(f"worker {worker_id} cmd={cmd} wait failed r={r}")
        return elapsed, self.read_slot(worker_id)

    def run_all_sync(
        self,
        cmd: int,
        *,
        n_ticks: int = 0,
        actions_per_worker: Sequence[Sequence[int]] | None = None,
        args_per_worker: Sequence[int] | None = None,
        arg2_per_worker: Sequence[int] | None = None,
        text: str = "",
        timeout_ms: int = 120000,
    ) -> tuple[float, list[WorkerSlotState]]:
        for i in range(self.n):
            acts = actions_per_worker[i] if actions_per_worker is not None else ()
            a1 = args_per_worker[i] if args_per_worker is not None else 0
            a2 = arg2_per_worker[i] if arg2_per_worker is not None else 0
            self._write_request(
                i, cmd, n_ticks=n_ticks, actions=acts, arg_u32=a1, arg2_u32=a2, text=text
            )
        handles = (W.HANDLE * self.n)(*self.ack_evs)
        t0 = time.perf_counter()
        for i in range(self.n):
            self.k32.SetEvent(self.req_evs[i])
        r = self.k32.WaitForMultipleObjects(self.n, handles, True, timeout_ms)
        elapsed = time.perf_counter() - t0
        if r >= self.n:
            raise RuntimeError(f"WaitForMultipleObjects(all) failed r={r} cmd={cmd}")
        return elapsed, [self.read_slot(i) for i in range(self.n)]

    def step_async_duration(
        self,
        duration_s: float,
        *,
        repeat: int = 4,
        action_fn: Callable[[int, int], Sequence[int]] | None = None,
        auto_reset_on_done: bool = True,
    ) -> dict:
        """True non-lockstep async stepping via WaitForMultipleObjects(bWaitAll=FALSE).

        Fast workers never block on slower workers. Returns aggregate and per-worker stats.
        """
        if action_fn is None:
            action_fn = lambda _w, _step: (0, 0, 0)

        all_handles = (W.HANDLE * self.n)(*self.ack_evs)
        worker_ticks = [0] * self.n
        worker_decisions = [0] * self.n
        worker_resets = [0] * self.n

        for i in range(self.n):
            self._write_request(i, CMD_STEP, n_ticks=repeat, actions=action_fn(i, 0))
            self.k32.SetEvent(self.req_evs[i])

        t0 = time.perf_counter()
        stop_at = t0 + duration_s
        k32 = self.k32
        ack_evs = self.ack_evs
        req_evs = self.req_evs

        while time.perf_counter() < stop_at:
            first = k32.WaitForMultipleObjects(self.n, all_handles, False, 10000)
            if first >= self.n:
                raise RuntimeError(f"async WaitForMultipleObjects failed r={first}")
            ready = [int(first)]
            for j in range(self.n):
                if j != first and k32.WaitForSingleObject(ack_evs[j], 0) == 0:
                    ready.append(j)
            for idx in ready:
                st = self.read_slot(idx)
                worker_ticks[idx] += st.executed_ticks
                worker_decisions[idx] += 1
                if auto_reset_on_done and (st.terminated or st.truncated):
                    worker_resets[idx] += 1
                    seed = 1000 + idx * 10000 + worker_resets[idx]
                    self._write_request(idx, CMD_RESET_FAST, arg_u32=seed)
                    k32.SetEvent(req_evs[idx])
                else:
                    acts = action_fn(idx, worker_decisions[idx])
                    self._write_request(idx, CMD_STEP, n_ticks=repeat, actions=acts)
                    k32.SetEvent(req_evs[idx])

        r = k32.WaitForMultipleObjects(self.n, all_handles, True, 30000)
        elapsed = time.perf_counter() - t0
        if r >= self.n:
            raise RuntimeError(f"async drain failed r={r}")
        for i in range(self.n):
            st = self.read_slot(i)
            worker_ticks[i] += st.executed_ticks
            worker_decisions[i] += 1

        total_ticks = sum(worker_ticks)
        total_decisions = sum(worker_decisions)
        per_worker_tps = [round(t / elapsed, 2) for t in worker_ticks]
        return {
            "workers": self.n,
            "repeat": repeat,
            "wall_s": round(elapsed, 4),
            "total_ticks": total_ticks,
            "total_decisions": total_decisions,
            "total_resets": sum(worker_resets),
            "aggregate_tps": round(total_ticks / elapsed, 2),
            "decisions_per_s": round(total_decisions / elapsed, 2),
            "per_worker_tps": per_worker_tps,
            "min_worker_tps": min(per_worker_tps),
            "max_worker_tps": max(per_worker_tps),
        }

    def snapshot_save(self, worker_id: int = 0, slot_id: int = 0) -> tuple[float, WorkerSlotState]:
        return self.run_one(worker_id, CMD_SNAPSHOT_SAVE, arg_u32=slot_id)

    def snapshot_restore(
        self, worker_id: int = 0, slot_id: int = 0
    ) -> tuple[float, WorkerSlotState]:
        return self.run_one(worker_id, CMD_SNAPSHOT_RESTORE, arg_u32=slot_id)

    def parity_hash(self, worker_id: int = 0) -> WorkerSlotState:
        _, st = self.run_one(worker_id, CMD_PARITY_HASH)
        return st

    def observe_all(self) -> list[WorkerSlotState]:
        _, states = self.run_all_sync(CMD_NOP)
        return states

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            for i in range(self.n):
                if self.procs[i] is not None and self.procs[i].poll() is None:
                    self._write_request(i, CMD_EXIT)
                    self.k32.SetEvent(self.req_evs[i])
        except Exception:
            pass
        deadline = time.perf_counter() + 2.0
        for p in self.procs:
            if p is not None and p.poll() is None:
                rem = max(0.05, deadline - time.perf_counter())
                try:
                    p.wait(timeout=rem)
                except subprocess.TimeoutExpired:
                    try:
                        p.terminate()
                        p.wait(timeout=2.0)
                    except Exception:
                        p.kill()
        for h in self.req_evs + self.ack_evs:
            if h:
                self.k32.CloseHandle(h)
        self.req_evs.clear()
        self.ack_evs.clear()
        try:
            self.mm.close()
        except Exception:
            pass
