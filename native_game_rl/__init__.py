"""native-game-rl: Connect Python RL and lookahead search directly to unmodified Windows games."""
from .discovery import DiscoveryManifest, discover_binary, run_dynamic_iat_probe
from .gym_wrapper import NativeGymWrapper
from .injector import (
    C_HEADERS_DIR,
    compile_x86_dll,
    compile_x86_exe,
    generate_dll_proxy_def,
    patch_pe_for_worker,
    stage_isolated_workers,
)
from .parity import NativeParityHarness
from .pe_patch import (
    BOOTSTRAP_MAGIC,
    DEFAULT_BOOTSTRAP_SYMBOL,
    DEFAULT_DLL_NAME,
    add_bridge_import,
    add_pre_entry_bootstrap,
)
from .pool import (
    NA_SHM_MAX_ACTIONS,
    NA_SHM_MAX_OBS,
    NA_SHM_PROTOCOL_MAGIC,
    NA_SHM_SLOT_BYTES,
    GenericAsyncShmPool,
    WorkerSlotState,
)
from .protocol import (
    CMD_CONSOLE,
    CMD_EXIT,
    CMD_NOP,
    CMD_PARITY_HASH,
    CMD_RESET_FAST,
    CMD_RESET_SEED,
    CMD_SNAPSHOT_RESTORE,
    CMD_SNAPSHOT_SAVE,
    CMD_STEP,
    NATIVE_ENV_CONTRACT_VERSION,
    NativeEnvAdapter,
    ParityReport,
    ResetResult,
    SnapshotHandle,
    StepResult,
)

__version__ = "0.1.0"

__all__ = [
    "BOOTSTRAP_MAGIC",
    "CMD_CONSOLE",
    "CMD_EXIT",
    "CMD_NOP",
    "CMD_PARITY_HASH",
    "CMD_RESET_FAST",
    "CMD_RESET_SEED",
    "CMD_SNAPSHOT_RESTORE",
    "CMD_SNAPSHOT_SAVE",
    "CMD_STEP",
    "C_HEADERS_DIR",
    "DEFAULT_BOOTSTRAP_SYMBOL",
    "DEFAULT_DLL_NAME",
    "DiscoveryManifest",
    "GenericAsyncShmPool",
    "NATIVE_ENV_CONTRACT_VERSION",
    "NA_SHM_MAX_ACTIONS",
    "NA_SHM_MAX_OBS",
    "NA_SHM_PROTOCOL_MAGIC",
    "NA_SHM_SLOT_BYTES",
    "NativeEnvAdapter",
    "NativeGymWrapper",
    "NativeParityHarness",
    "ParityReport",
    "ResetResult",
    "SnapshotHandle",
    "StepResult",
    "WorkerSlotState",
    "__version__",
    "add_bridge_import",
    "add_pre_entry_bootstrap",
    "compile_x86_dll",
    "compile_x86_exe",
    "discover_binary",
    "generate_dll_proxy_def",
    "patch_pe_for_worker",
    "run_dynamic_iat_probe",
    "stage_isolated_workers",
]
