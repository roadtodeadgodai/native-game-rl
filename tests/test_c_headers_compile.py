"""Verify all 7 C headers compile cleanly together under MSVC x86 /W3 /std:c11."""
from __future__ import annotations

from pathlib import Path

from native_game_rl import BOOTSTRAP_MAGIC, compile_x86_dll


def test_all_c_headers_compile_cleanly_in_x86_dll(tmp_path: Path) -> None:
    src = tmp_path / "headers_smoke.c"
    src.write_text(
        '#include "gl_al_headless_stubs.h"\n'
        '#include "d3d9_headless_stubs.h"\n'
        '#include "dinput8_input_inject.h"\n'
        '#include "blocking_profiler.h"\n'
        '#include "deep_profiler.h"\n'
        '#include "shm_worker_core.h"\n'
        '#include "dirty_snapshot.h"\n'
        "__declspec(dllexport) unsigned __cdecl NGRLBootstrap(void) {\n"
        "    NaHeadlessStubStats st;\n"
        "    memset(&st, 0, sizeof(st));\n"
        f"    return 0x{BOOTSTRAP_MAGIC:08X}u;\n"
        "}\n",
        encoding="ascii",
    )
    dll = compile_x86_dll([src], tmp_path / "ngrl_worker.dll", build_dir=tmp_path)
    assert dll.is_file() and dll.stat().st_size > 4096
