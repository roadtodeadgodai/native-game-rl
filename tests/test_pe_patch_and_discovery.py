"""Unit tests for PE32 binary discovery, import categorization, PE patching, and ParityHarness."""
from __future__ import annotations

from pathlib import Path

import pytest

from native_game_rl import (
    NATIVE_ENV_CONTRACT_VERSION,
    NativeParityHarness,
    ParityReport,
    ResetResult,
    SnapshotHandle,
    StepResult,
    compile_x86_exe,
    discover_binary,
    patch_pe_for_worker,
)
from native_game_rl.discovery import categorize_import

REPO_ROOT = Path(__file__).resolve().parents[1]
DEMO_GAME_C = REPO_ROOT / "examples" / "demo_arena" / "demo_game.c"


def test_import_categorization_covers_gl_d3d9_al_dsound_timing_input() -> None:
    assert categorize_import("opengl32.dll", "glClear") == "graphics"
    assert categorize_import("d3d9.dll", "Direct3DCreate9") == "graphics"
    assert categorize_import("d3dx9_43.dll", "D3DXCreateTexture") == "graphics"
    assert categorize_import("OpenAL32.dll", "alSourcePlay") == "audio"
    assert categorize_import("dsound.dll", "DirectSoundCreate8") == "audio"
    assert categorize_import("GDI32.dll", "SwapBuffers") == "timing_framelimiter"
    assert categorize_import("KERNEL32.dll", "Sleep") == "timing_framelimiter"
    assert categorize_import("KERNEL32.dll", "QueryPerformanceCounter") == "timing_framelimiter"
    assert categorize_import("USER32.dll", "GetAsyncKeyState") == "input"
    assert categorize_import("USER32.dll", "PeekMessageA") == "input"
    assert categorize_import("dinput8.dll", "DirectInput8Create") == "input"
    assert categorize_import("XINPUT1_3.dll", "XInputGetState") == "input"


def test_discover_and_patch_compiled_demo_exe(tmp_path: Path) -> None:
    exe = compile_x86_exe([DEMO_GAME_C], tmp_path / "demo_game.exe", build_dir=tmp_path)
    manifest = discover_binary(exe)
    assert manifest.binary_info["machine"] == "x86_32"
    assert manifest.function_stats["recovered_functions"] >= 5
    assert "Sleep" in manifest.draft_adapter_manifest["framelimiter_apis_detected"]
    assert any(i["symbol"] == "GetAsyncKeyState" for i in manifest.import_categories["input"])

    patched = tmp_path / "demo_game.patched.exe"
    report = patch_pe_for_worker(exe, patched, disable_aslr=True)
    assert patched.is_file()
    assert report["original_imports_unchanged"] is True
    assert report["entrypoint_unchanged"] is False
    assert report["dll"] == "ngrl_worker.dll"
    assert report["bootstrap"] == "NGRLBootstrap"

    with pytest.raises(ValueError):
        patch_pe_for_worker(exe, exe)


def test_parity_harness_matches_and_detects_divergence() -> None:
    class _DummyEnv:
        contract_version = NATIVE_ENV_CONTRACT_VERSION
        game_id = "dummy_parity"
        num_workers = 1

        def __init__(self, use_stubs: bool, inject_bug: bool = False):
            self.use_stubs = use_stubs
            self.inject_bug = inject_bug
            self.tick = 0
            self.state = 0

        def metadata(self):
            return {"use_stubs": self.use_stubs}

        def reset(self, *, seeds=None, fast=True):
            self.tick = 0
            self.state = (seeds[0] if seeds else 1) * 17
            return ResetResult(observations=[[float(self.state)]], reset_ms=0.1, seed=seeds[0] if seeds else 1)

        def step(self, actions, *, repeat=1):
            for _ in range(repeat):
                self.tick += 1
                self.state = (self.state * 1103515245 + int(actions[0]) + 12345) & 0x7FFFFFFF
                if self.inject_bug and self.use_stubs and self.tick == 25:
                    self.state ^= 1
            return StepResult(
                observations=[[float(self.state)]],
                rewards=[0.0],
                terminated=[False],
                truncated=[False],
                executed_ticks=repeat,
            )

        def observe(self):
            return [[float(self.state)]]

        def snapshot(self, worker_id=0):
            return SnapshotHandle(worker_id=worker_id, snapshot_id=0)

        def restore(self, handle):
            return ResetResult(observations=self.observe())

        def parity_hash(self, worker_id=0):
            return f"{self.tick:08x}{self.state:08x}"

        def close(self):
            pass

    ok_report = NativeParityHarness(lambda s: _DummyEnv(s, False)).verify(
        seed=42, action_sequence=[1, 2, 3, 4] * 10, repeat=2, check_interval_steps=5
    )
    assert isinstance(ok_report, ParityReport)
    assert ok_report.matched is True
    assert ok_report.ticks_compared == 80

    bad_report = NativeParityHarness(lambda s: _DummyEnv(s, True)).verify(
        seed=42, action_sequence=[1, 2, 3, 4] * 10, repeat=1, check_interval_steps=5
    )
    assert bad_report.matched is False
    assert bad_report.first_mismatch_tick == 25
