"""Versioned NativeEnvV1 contract for native accelerated game environments."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable

NATIVE_ENV_CONTRACT_VERSION = "NativeEnvV1"

# Standard binary SHM command IDs shared across native workers
CMD_NOP = 0
CMD_STEP = 1
CMD_CONSOLE = 2
CMD_RESET_FAST = 3
CMD_RESET_SEED = 4
CMD_SNAPSHOT_SAVE = 5
CMD_SNAPSHOT_RESTORE = 6
CMD_PARITY_HASH = 7
CMD_EXIT = 9


@dataclass(frozen=True)
class SnapshotHandle:
    """Opaque reference to an in-process or serialized native memory snapshot."""

    worker_id: int
    snapshot_id: int
    byte_size: int = 0
    dirty_pages: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ResetResult:
    """Result of resetting one or more native worker environments."""

    observations: Any
    info: dict[str, Any] = field(default_factory=dict)
    reset_ms: float = 0.0
    seed: int | None = None


@dataclass
class StepResult:
    """Result of advancing one or more native worker environments."""

    observations: Any
    rewards: Any
    terminated: Any
    truncated: Any
    executed_ticks: int
    info: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ParityReport:
    """Structured outcome of comparing a stubbed headless worker against an unstubbed reference."""

    game_id: str
    seed: int
    ticks_compared: int
    matched: bool
    first_mismatch_tick: int | None = None
    mismatch_detail: str = ""
    stubbed_hash: str = ""
    reference_hash: str = ""
    extra: dict[str, Any] = field(default_factory=dict)


@runtime_checkable
class NativeEnvAdapter(Protocol):
    """Minimal versioned interface implemented by every native accelerated game adapter."""

    contract_version: str
    game_id: str
    num_workers: int

    def metadata(self) -> dict[str, Any]: ...

    def reset(self, *, seeds: list[int] | None = None, fast: bool = True) -> ResetResult: ...

    def step(self, actions: Any, *, repeat: int = 1) -> StepResult: ...

    def observe(self) -> Any: ...

    def snapshot(self, worker_id: int = 0) -> SnapshotHandle: ...

    def restore(self, handle: SnapshotHandle) -> ResetResult: ...

    def parity_hash(self, worker_id: int = 0) -> str: ...

    def close(self) -> None: ...
