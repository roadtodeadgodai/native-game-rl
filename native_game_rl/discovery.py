"""Automated Binary Discovery Engine for arbitrary 32-bit x86 Windows PE32 executables.

100% game-agnostic: takes ONLY a stripped PE32 x86 executable path (never source code,
PDBs, or hardcoded game offsets) and produces a structured DiscoveryManifest containing:
  1. PE sections, exports, and categorized import inventory:
     - graphics, audio, timing_framelimiter, input, window_os, storage_io, other
  2. Static .text function recovery, direct call graph, IAT cross-references, and
     Capstone x86-32 disassembly feature extraction (loops, prologues, writable globals)
  3. Ranked candidate classification:
     - game_loop_candidates (outer loop calling timing/SwapBuffers/PeekMessage)
     - tick_candidates (state-updating callees & high-fanout simulation functions)
     - render_candidates & audio_candidates
     - input_candidates & state_global_candidates
  4. Optional live Dynamic IAT Trace Probe (runs a generic x86 probe DLL on a patched
     temporary copy to measure live API call frequencies and hot caller RVAs)
  5. Draft Adapter Manifest with recommended headless stubs & detour readiness
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
import hashlib
import json
import math
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import time
from typing import Any

from capstone import CS_ARCH_X86, CS_MODE_32, Cs
from capstone.x86 import X86_OP_MEM
import pefile

from .injector import compile_x86_dll, patch_pe_for_worker

# ============================================================================
# API categorization rules (100% game-agnostic Win32 / OpenGL / OpenAL / SDL)
# ============================================================================
GRAPHICS_DLLS = {
    "opengl32.dll",
    "glu32.dll",
    "d3d9.dll",
    "d3d10.dll",
    "d3d11.dll",
    "d3d12.dll",
    "dxgi.dll",
    "vulkan-1.dll",
}

AUDIO_DLLS = {
    "openal32.dll",
    "dsound.dll",
    "xaudio2_7.dll",
    "xaudio2_8.dll",
    "xaudio2_9.dll",
    "fmod.dll",
    "fmodex.dll",
    "fmodstudio.dll",
}

AUDIO_SYMBOLS = {
    "PlaySoundA",
    "PlaySoundW",
    "waveOutOpen",
    "waveOutWrite",
    "waveOutPrepareHeader",
    "waveOutReset",
    "waveOutClose",
    "midiOutShortMsg",
    "mciSendStringA",
    "mciSendStringW",
}

TIMING_FRAMELIMITER_SYMBOLS = {
    "Sleep",
    "SleepEx",
    "SwapBuffers",
    "wglSwapLayerBuffers",
    "timeGetTime",
    "timeBeginPeriod",
    "timeEndPeriod",
    "QueryPerformanceCounter",
    "QueryPerformanceFrequency",
    "GetTickCount",
    "GetTickCount64",
    "WaitForSingleObject",
    "WaitForSingleObjectEx",
    "WaitForMultipleObjects",
    "DwmFlush",
    "SDL_Delay",
    "SDL_GL_SwapWindow",
    "glfwSwapBuffers",
}

INPUT_SYMBOLS = {
    "GetAsyncKeyState",
    "GetKeyState",
    "GetKeyboardState",
    "PeekMessageA",
    "PeekMessageW",
    "GetMessageA",
    "GetMessageW",
    "DispatchMessageA",
    "DispatchMessageW",
    "TranslateMessage",
    "GetRawInputData",
    "RegisterRawInputDevices",
    "DirectInput8Create",
    "XInputGetState",
    "joyGetPosEx",
    "SDL_PollEvent",
    "SDL_GetKeyboardState",
    "glfwPollEvents",
    "glfwGetKey",
}

WINDOW_OS_SYMBOLS = {
    "RegisterClassA",
    "RegisterClassW",
    "RegisterClassExA",
    "RegisterClassExW",
    "CreateWindowExA",
    "CreateWindowExW",
    "DestroyWindow",
    "ShowWindow",
    "UpdateWindow",
    "DefWindowProcA",
    "DefWindowProcW",
    "GetDC",
    "ReleaseDC",
    "ChoosePixelFormat",
    "SetPixelFormat",
    "wglCreateContext",
    "wglMakeCurrent",
    "wglDeleteContext",
    "wglGetProcAddress",
    "wglGetCurrentContext",
    "AdjustWindowRect",
    "SetWindowTextA",
    "SetWindowTextW",
}

STORAGE_IO_SYMBOLS = {
    "CreateFileA",
    "CreateFileW",
    "DeleteFileA",
    "DeleteFileW",
    "CreateDirectoryA",
    "CreateDirectoryW",
    "MoveFileExA",
    "MoveFileExW",
    "CopyFileA",
    "CopyFileW",
    "SHGetFolderPathA",
    "SHGetFolderPathW",
    "SHGetKnownFolderPath",
    "SHFileOperationA",
    "SHFileOperationW",
    "fopen",
    "_wfopen",
    "remove",
}

GDI_GRAPHICS_SYMBOLS = {
    "BitBlt",
    "StretchBlt",
    "StretchDIBits",
    "SetDIBitsToDevice",
    "CreateDIBSection",
    "BeginPaint",
    "EndPaint",
    "PatBlt",
}

KNOWN_DETOUR_PROLOGUES = (
    ("aligned_ebp_16", bytes.fromhex("558bec83e4f0")),
    ("seh_ebp", bytes.fromhex("558bec6aff")),
    ("aligned_ebp_8", bytes.fromhex("558bec83e4f8")),
    ("outer_ebx", bytes.fromhex("538bdc83ec08")),
    ("standard_ebp", bytes.fromhex("558bec")),
)


def categorize_import(dll_name: str, symbol: str | None) -> str:
    dll_l = dll_name.lower()
    sym = symbol or ""
    if sym in TIMING_FRAMELIMITER_SYMBOLS:
        return "timing_framelimiter"
    if sym in INPUT_SYMBOLS:
        return "input"
    if sym in WINDOW_OS_SYMBOLS:
        return "window_os"
    if sym in STORAGE_IO_SYMBOLS:
        return "storage_io"
    if dll_l in AUDIO_DLLS or dll_l.startswith(("xaudio2", "dsound", "openal", "fmod")) or sym in AUDIO_SYMBOLS:
        return "audio"
    if (
        dll_l in GRAPHICS_DLLS
        or dll_l.startswith(("d3dx9", "d3dx10", "d3dx11", "d3d9", "d3d11", "dxgi"))
        or (dll_l == "gdi32.dll" and sym in GDI_GRAPHICS_SYMBOLS)
    ):
        return "graphics"
    if sym.startswith("gl") and len(sym) > 2 and sym[2].isupper():
        return "graphics"
    if sym.startswith("al") and len(sym) > 2 and sym[2].isupper():
        return "audio"
    if dll_l.startswith(("dinput", "xinput")):
        return "input"
    return "other"


@dataclass
class DiscoveryManifest:
    schema_version: str = "NativeAccelDiscoveryV1"
    binary_info: dict[str, Any] = field(default_factory=dict)
    sections: list[dict[str, Any]] = field(default_factory=list)
    exports: list[dict[str, Any]] = field(default_factory=list)
    imports_by_dll: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    import_categories: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    dynamic_gl_loader_detected: bool = False
    dynamic_gl_symbols_in_rdata: list[str] = field(default_factory=list)
    function_stats: dict[str, Any] = field(default_factory=dict)
    game_loop_candidates: list[dict[str, Any]] = field(default_factory=list)
    tick_candidates: list[dict[str, Any]] = field(default_factory=list)
    render_candidates: list[dict[str, Any]] = field(default_factory=list)
    audio_candidates: list[dict[str, Any]] = field(default_factory=list)
    input_candidates: list[dict[str, Any]] = field(default_factory=list)
    state_global_candidates: list[dict[str, Any]] = field(default_factory=list)
    dynamic_probe: dict[str, Any] | None = None
    draft_adapter_manifest: dict[str, Any] = field(default_factory=dict)
    analysis_time_s: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def save_json(self, path: Path | str) -> Path:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(self.to_dict(), indent=2) + "\n", encoding="utf-8")
        return p


def _scan_text_structure(
    code: bytes,
    text_rva: int,
    image_base: int,
    entry_rva: int,
    iat_va_map: dict[int, dict[str, Any]],
) -> tuple[list[int], dict[int, list[int]], dict[int, list[dict[str, Any]]]]:
    """Fast static x86-32 recovery of function starts, direct call graph, and IAT xrefs."""
    code_len = len(code)
    text_va_lo = image_base + text_rva
    text_va_hi = text_va_lo + code_len

    # 1. Collect all direct CALL rel32 targets (0xE8) and standard prologues
    direct_call_sites: list[tuple[int, int]] = []  # (site_rva, target_rva)
    call_target_hits: Counter[int] = Counter()

    idx = code.find(b"\xe8")
    while idx != -1 and idx + 5 <= code_len:
        rel = struct.unpack_from("<i", code, idx + 1)[0]
        target_off = idx + 5 + rel
        if 0 <= target_off < code_len:
            # Filter out obvious mid-instruction false positives by checking target start byte
            # or preceding padding (CC/90/C3/C2/00)
            b0 = code[target_off]
            prev = code[target_off - 1] if target_off > 0 else 0xCC
            if prev in (0xCC, 0x90, 0xC3, 0x00) or b0 in (0x55, 0x53, 0x56, 0x57, 0x51, 0x83, 0x81, 0x6A, 0xA1, 0x8B):
                t_rva = text_rva + target_off
                direct_call_sites.append((text_rva + idx, t_rva))
                call_target_hits[t_rva] += 1
        idx = code.find(b"\xe8", idx + 1)

    func_start_set: set[int] = set()
    if text_rva <= entry_rva < text_rva + code_len:
        func_start_set.add(entry_rva)

    # Add high-confidence E8 call targets
    for t_rva, hits in call_target_hits.items():
        off = t_rva - text_rva
        prev = code[off - 1] if off > 0 else 0xCC
        b0 = code[off]
        if (
            prev in (0xCC, 0x90, 0xC3)
            or (off & 0xF) == 0
            or (off + 3 <= code_len and code[off : off + 3] in (b"\x55\x8b\xec", b"\x53\x8b\xdc"))
            or hits >= 2
        ):
            if b0 != 0xCC and b0 != 0x90:
                func_start_set.add(t_rva)

    # Also add standard MSVC prologues preceded by alignment/ret padding
    for pat in (b"\x55\x8b\xec", b"\x53\x8b\xdc"):
        pos = code.find(pat)
        while pos != -1:
            if pos == 0 or code[pos - 1] in (0xCC, 0x90, 0xC3) or (pos & 0xF) == 0:
                func_start_set.add(text_rva + pos)
            pos = code.find(pat, pos + 1)

    func_starts = sorted(func_start_set)
    if not func_starts:
        func_starts = [text_rva]

    def owner_func(site_rva: int) -> int:
        i = bisect_right(func_starts, site_rva) - 1
        return func_starts[max(0, i)]

    # 2. Build direct call graph: caller_rva -> list[callee_rva]
    call_graph: dict[int, list[int]] = defaultdict(list)
    for site_rva, target_rva in direct_call_sites:
        if target_rva in func_start_set:
            caller = owner_func(site_rva)
            if caller != target_rva:
                call_graph[caller].append(target_rva)

    # 3. Scan for indirect IAT references: FF 15 <va>, FF 25 <va>, A1 <va>, 8B modrm <va>
    iat_by_func: dict[int, list[dict[str, Any]]] = defaultdict(list)
    if iat_va_map:
        min_iat = min(iat_va_map)
        max_iat = max(iat_va_map)
        # Fast scan for FF 15 (call [iat]) and FF 25 (jmp [iat])
        for opcode in (b"\xff\x15", b"\xff\x25"):
            pos = code.find(opcode)
            while pos != -1 and pos + 6 <= code_len:
                va = struct.unpack_from("<I", code, pos + 2)[0]
                if min_iat <= va <= max_iat and va in iat_va_map:
                    fn = owner_func(text_rva + pos)
                    iat_by_func[fn].append({
                        "site_rva": text_rva + pos,
                        "kind": "call" if opcode == b"\xff\x15" else "jmp",
                        **iat_va_map[va],
                    })
                pos = code.find(opcode, pos + 1)
        # Also scan MOV reg, [iat] (8B 05/0D/15/1D/25/2D/35/3D <va>) used by MSVC /O2 cached IAT calls!
        for modrm in (0x05, 0x0D, 0x15, 0x1D, 0x25, 0x2D, 0x35, 0x3D):
            pat = bytes((0x8B, modrm))
            pos = code.find(pat)
            while pos != -1 and pos + 6 <= code_len:
                va = struct.unpack_from("<I", code, pos + 2)[0]
                if min_iat <= va <= max_iat and va in iat_va_map:
                    fn = owner_func(text_rva + pos)
                    iat_by_func[fn].append({
                        "site_rva": text_rva + pos,
                        "kind": "load_iat",
                        **iat_va_map[va],
                    })
                pos = code.find(pat, pos + 1)
        # A1 <va> (MOV EAX, [iat])
        pos = code.find(b"\xa1")
        while pos != -1 and pos + 5 <= code_len:
            va = struct.unpack_from("<I", code, pos + 1)[0]
            if min_iat <= va <= max_iat and va in iat_va_map:
                fn = owner_func(text_rva + pos)
                iat_by_func[fn].append({
                    "site_rva": text_rva + pos,
                    "kind": "load_iat",
                    **iat_va_map[va],
                })
            pos = code.find(b"\xa1", pos + 1)

    return func_starts, call_graph, iat_by_func


def _detect_detour_prologue(raw_prefix: bytes) -> dict[str, Any]:
    for label, sig in KNOWN_DETOUR_PROLOGUES:
        if raw_prefix.startswith(sig):
            return {
                "detour_ready": True,
                "prologue_kind": label,
                "patch_len": max(5, len(sig)),
                "prefix_hex": raw_prefix[:12].hex(),
            }
    return {
        "detour_ready": len(raw_prefix) >= 5,
        "prologue_kind": "generic_x86",
        "patch_len": 5,
        "prefix_hex": raw_prefix[:12].hex(),
    }


def _disasm_function_features(
    md: Cs,
    code: bytes,
    text_rva: int,
    image_base: int,
    fn_rva: int,
    fn_end_rva: int,
    writable_va_ranges: list[tuple[int, int]],
) -> dict[str, Any]:
    """Disassemble one function with Capstone x86-32 to extract loops, globals, and prologue."""
    start_off = fn_rva - text_rva
    # Bound disassembly to 16 KiB max per function to stay fast on giant functions
    size = min(fn_end_rva - fn_rva, 16384)
    chunk = code[start_off : start_off + size]
    fn_va = image_base + fn_rva
    fn_va_end = fn_va + size

    insn_count = 0
    back_edges = 0
    ret_count = 0
    direct_calls = 0
    indirect_calls = 0
    writable_globals: Counter[int] = Counter()
    safe_prologue_bytes = 0
    prologue_rel_free = True

    for insn in md.disasm(chunk, fn_va):
        insn_count += 1
        if safe_prologue_bytes < 5:
            # Check if instruction in first 5 bytes has PC-relative operand (call/jmp/jcc)
            if insn.mnemonic.startswith(("j", "call", "loop")):
                prologue_rel_free = False
            safe_prologue_bytes += insn.size

        mnem = insn.mnemonic
        if mnem in ("ret", "retn"):
            ret_count += 1
        elif mnem == "call":
            if insn.operands and insn.operands[0].type != X86_OP_MEM and not insn.op_str.startswith("e"):
                direct_calls += 1
            else:
                indirect_calls += 1
        elif mnem.startswith("j") or mnem.startswith("loop"):
            if insn.operands and insn.operands[0].type == 2:  # X86_OP_IMM
                target = insn.operands[0].imm
                if fn_va <= target < insn.address:
                    back_edges += 1

        # Inspect memory operands for absolute writable .data/.bss references
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.disp:
                disp = op.mem.disp & 0xFFFFFFFF
                for lo, hi in writable_va_ranges:
                    if lo <= disp < hi:
                        writable_globals[disp] += 1
                        break

    prologue_info = _detect_detour_prologue(chunk[:16])
    prologue_info["safe_patch_bytes"] = safe_prologue_bytes if prologue_rel_free else 0
    return {
        "rva": hex(fn_rva),
        "va": hex(fn_va),
        "size_bytes": fn_end_rva - fn_rva,
        "insn_count": insn_count,
        "back_edges": back_edges,
        "has_loop": back_edges > 0,
        "ret_count": ret_count,
        "direct_calls": direct_calls,
        "indirect_calls": indirect_calls,
        "writable_global_refs": len(writable_globals),
        "writable_global_hits": sum(writable_globals.values()),
        "top_writable_globals": [
            {"va": hex(va), "rva": hex(va - image_base), "refs": cnt}
            for va, cnt in writable_globals.most_common(8)
        ],
        "prologue": prologue_info,
    }


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = float(len(data))
    ent = 0.0
    for c in counts.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


def _detect_problem_classes(
    *,
    exe_path: Path,
    is_signed: bool,
    sections: list[dict[str, Any]],
    imports_by_dll: dict[str, list[dict[str, Any]]],
    import_categories: dict[str, list[dict[str, Any]]],
    dynamic_gl_loader: bool,
    text_rva: int,
    text_bytes: bytes,
    proxy_candidates: list[str],
    raw_bytes: bytes = b"",
) -> list[dict[str, Any]]:
    """Automatically detect recurring native-acceleration problem classes from static PE signals.

    Policy (user directive 04.12.2026): Every manually solved problem class must be encoded as an
    automated detector here so future games inherit the diagnosis and mitigation out of the box.
    """
    problems: list[dict[str, Any]] = []
    sec_names = {s["name"].lower() for s in sections}
    all_symbols: set[str] = set()
    ordinal_only_dlls: list[dict[str, Any]] = []
    for dll, entries in imports_by_dll.items():
        named = [e for e in entries if e.get("symbol")]
        ords = [e for e in entries if not e.get("symbol") and e.get("ordinal") is not None]
        for e in named:
            all_symbols.add(str(e["symbol"]))
        if ords and not named:
            ordinal_only_dlls.append({"dll": dll, "ordinals": [e["ordinal"] for e in ords[:16]]})

    # 1. Authenticode / DRM / Launcher-wrapped binary
    drm_sections = sorted(sec_names & {".rkstr", ".bind", ".vmp0", ".vmp1", ".securom", ".themida", ".enigma"})
    if is_signed or drm_sections:
        problems.append({
            "id": "signed_or_drm_wrapped_binary",
            "severity": "high",
            "evidence": {"authenticode_signed": is_signed, "drm_sections": drm_sections},
            "auto_mitigation": (
                f"Do NOT patch EXE in place; deploy non-invasive DLL proxy ({proxy_candidates[:2]}) "
                "with INI config transport (na_shm_open_named)."
            ),
        })

    # 2. External launcher companion / Steam entitlement wrapper
    sibling_launchers: list[str] = []
    if exe_path.parent.is_dir():
        for cand in exe_path.parent.iterdir():
            low = cand.name.lower()
            if cand.is_file() and cand.name != exe_path.name and (
                low.startswith("play") or "launcher" in low or low.startswith("steam_api")
            ):
                sibling_launchers.append(cand.name)
    if sibling_launchers or ".rkstr" in sec_names:
        problems.append({
            "id": "external_launcher_and_single_instance_constraint",
            "severity": "medium",
            "evidence": {"companion_files": sorted(sibling_launchers)[:8], "has_rkstr": ".rkstr" in sec_names},
            "auto_mitigation": (
                "Use documented launcher handoff (e.g. steam://rungameid/...) + INI config file instead of "
                "env vars; verify whether N>1 parallel instances are permitted by the launcher."
            ),
        })

    # 3. Encrypted / packed .text prefix (detected via 64 KiB Shannon entropy windows)
    high_ent_ranges: list[dict[str, Any]] = []
    win = 65536
    cur_start: int | None = None
    cur_max_ent = 0.0
    for off in range(0, len(text_bytes), win):
        chunk = text_bytes[off : off + win]
        if len(chunk) < 4096:
            continue
        ent = _shannon_entropy(chunk)
        if ent >= 7.25:
            if cur_start is None:
                cur_start = text_rva + off
                cur_max_ent = ent
            else:
                cur_max_ent = max(cur_max_ent, ent)
        elif cur_start is not None:
            high_ent_ranges.append({
                "start_rva": hex(cur_start),
                "end_rva": hex(text_rva + off),
                "max_entropy": round(cur_max_ent, 3),
            })
            cur_start = None
    if cur_start is not None:
        high_ent_ranges.append({
            "start_rva": hex(cur_start),
            "end_rva": hex(text_rva + len(text_bytes)),
            "max_entropy": round(cur_max_ent, 3),
        })
    if high_ent_ranges:
        problems.append({
            "id": "encrypted_or_packed_code_region",
            "severity": "medium",
            "evidence": {"high_entropy_windows": high_ent_ranges[:8]},
            "auto_mitigation": (
                "Static disassembly in high-entropy .text ranges is encrypted on disk; "
                "rely on runtime post-unpacking detour installation and live blocking_profiler.h."
            ),
        })

    # 4. Multi-threaded engine synchronization (global Sleep bypass & naive snapshot deadlock risk)
    mt_syms = sorted(all_symbols & {
        "CreateThread", "_beginthreadex", "WaitForSingleObject", "WaitForSingleObjectEx",
        "WaitForMultipleObjects", "CreateSemaphoreA", "CreateSemaphoreW", "ReleaseSemaphore",
        "InitializeCriticalSection", "InitializeCriticalSectionAndSpinCount",
    })
    if len(mt_syms) >= 3:
        problems.append({
            "id": "multithreaded_engine",
            "severity": "high",
            "evidence": {"sync_apis": mt_syms},
            "auto_mitigation": (
                "NEVER bypass Sleep(0) globally (starves main thread); bypass Sleep(ms>=1) ONLY on "
                "simulation thread (tid==g_sim_tid); use blocking_profiler.h to locate WaitForSingleObject "
                "render barriers; use owner_tid + thread-quiescent barrier for dirty_snapshot.h."
            ),
        })

    # 5. Ordinal-only DLL imports (e.g. DSOUND.dll)
    if ordinal_only_dlls:
        problems.append({
            "id": "ordinal_only_imports",
            "severity": "low",
            "evidence": {"dlls": ordinal_only_dlls},
            "auto_mitigation": "Use na_patch_iat_ordinal() from gl_al_headless_stubs.h instead of symbol-name IAT patching.",
        })

    # 6. Direct3D 9 per-device COM vtable + overlay reclaim & VSync override
    has_d3d9 = any(e["dll"].lower().startswith("d3d9") for e in import_categories["graphics"])
    if has_d3d9:
        problems.append({
            "id": "d3d9_com_vtable_reset_and_overlay_reclaim",
            "severity": "high",
            "evidence": {"d3d9_imports": [e["symbol"] for e in import_categories["graphics"] if e["dll"].lower().startswith("d3d9")]},
            "auto_mitigation": (
                "Use d3d9_headless_stubs.h: force D3DPRESENT_INTERVAL_IMMEDIATE (0x80000000) in CreateDevice & Reset, "
                "ignore helper devices <320x240, re-hook inside Reset(), and call na_d3d9_rehook_saved_vtable() post-overlay."
            ),
        })
        problems.append({
            "id": "d3d9_occlusion_query_stall_on_raw_draw_stubbing",
            "severity": "high",
            "evidence": {"graphics_api": "d3d9", "multithreaded_render_risk": len(mt_syms) >= 3},
            "auto_mitigation": (
                "Prefer bypassing the high-level Render() call site in the main game loop via na_patch_call_site() "
                "(skipping CPU draw-list submission cleanly) rather than stubbing mid-pipeline BeginScene/EndScene/Present, "
                "which can trigger occlusion-query stalls and IDirect3DDevice9::Reset() loops."
            ),
        })

    # 7. DirectInput8 multi-device keyboard polling
    has_dinput = any(e["dll"].lower().startswith("dinput") for e in import_categories["input"])
    if has_dinput:
        problems.append({
            "id": "dinput8_multi_device_polling",
            "severity": "medium",
            "evidence": {"dinput_dlls": sorted({e["dll"] for e in import_categories["input"] if e["dll"].lower().startswith("dinput")})},
            "auto_mitigation": (
                "Use dinput8_input_inject.h matching cb_data==256 across ALL SysKeyboard device instances "
                "(not only the last CreateDevice handle) plus GetKeyboardState fallback."
            ),
        })

    # 8. Dynamic OpenGL loader (wglGetProcAddress / glad / GLEW)
    if dynamic_gl_loader:
        problems.append({
            "id": "dynamic_opengl_function_pointer_table",
            "severity": "medium",
            "evidence": {"dynamic_gl_loader": True},
            "auto_mitigation": "Hook wglGetProcAddress + patch resolved GL pointer tables and release GL context via wglDeleteContext.",
        })

    # 9. Headless CPU-side PNG/Image decompression overhead (libpng / stb_image / zlib pixel decode)
    #    Common engine bottleneck: even after GPU/GL rendering is stubbed, CPU-side
    #    PNG decoding during room/level transitions burned 14-65% of total simulation time.
    img_sigs_found: list[str] = []
    if raw_bytes:
        for sig in (b"libpng error:", b"libpng warning:", b"png_read_", b"stbi_load", b"Not a PNG file"):
            if sig in raw_bytes:
                img_sigs_found.append(sig.decode("ascii", errors="ignore"))
    if img_sigs_found:
        problems.append({
            "id": "headless_cpu_image_decode_overhead",
            "severity": "high",
            "evidence": {"embedded_decoder_signatures": img_sigs_found},
            "auto_mitigation": (
                "Profile level/room-init asset loaders with deep_profiler.h; replace CPU-side PNG pixel "
                "decompression (e.g. ImagePNG::LoadFromStream) with a 24-byte IHDR-only header reader + "
                "(path -> w,h) RAM cache that preserves exact dimensions while skipping zlib decode and disk I/O."
            ),
        })

    # 10. Headless CPU-side Audio (OGG Vorbis / WAV) decompression overhead
    #     Common engine bottleneck: even after OpenAL is stubbed, MusicManager
    #     and SFX::Preload still opened & decoded .ogg/.wav via libvorbis (13-26% of runtime).
    aud_sigs_found: list[str] = []
    if raw_bytes:
        for sig in (b"vorbis", b"OggS", b"stb_vorbis", b"ov_read", b".ogg"):
            if sig in raw_bytes:
                aud_sigs_found.append(sig.decode("ascii", errors="ignore"))
    if len(aud_sigs_found) >= 2:
        problems.append({
            "id": "headless_cpu_audio_decode_overhead",
            "severity": "high",
            "evidence": {"embedded_audio_decoder_signatures": aud_sigs_found},
            "auto_mitigation": (
                "Bypass MusicManager track switching, SFX preloading, and route AudioEngine::LoadSoundStream "
                "to its built-in empty-sound return path so zero .ogg/.wav files are opened or decoded on CPU."
            ),
        })

    # 11. Redundant immutable-asset filesystem probing (GetFileAttributesW / GetLongPathNameW / _access storm)
    #     Common engine bottleneck: 30-55% of multi-floor & reset time was burned
    #     in NTFS ZwQueryAttributesFile / GetLongPathNameW syscalls probing loose override paths for packed assets.
    fs_probe_syms = sorted(all_symbols & {
        "GetFileAttributesA", "GetFileAttributesW", "FindFirstFileW", "FindFirstFileA",
        "GetFullPathNameW", "GetLongPathNameW", "_access", "_waccess",
    })
    if len(fs_probe_syms) >= 2:
        problems.append({
            "id": "redundant_immutable_asset_fs_probing",
            "severity": "high",
            "evidence": {"fs_probe_imports": fs_probe_syms},
            "auto_mitigation": (
                "Install bounded in-process immutable-asset path caches via 5-byte trampolines on "
                "KERNELBASE!GetFileAttributesW & KERNEL32!GetLongPathNameW plus IAT _access/GetFileAttributesA "
                "(strictly excluding mutable saves, logs, and config files)."
            ),
        })

    # 12. Idle scripting VM GC overhead during transitions (e.g. Lua lua_gc with mods disabled)
    #     Common engine bottleneck: Room::Init called lua_gc(LUA_GCCOLLECT)
    #     on every room transition even with EnableMods=0.
    lua_dlls = [dll for dll in imports_by_dll if "lua" in dll.lower()]
    if lua_dlls and ("lua_gc" in all_symbols or "lua_pcallk" in all_symbols):
        problems.append({
            "id": "idle_script_vm_gc_overhead",
            "severity": "medium",
            "evidence": {"script_vm_dlls": lua_dlls, "has_lua_gc": "lua_gc" in all_symbols},
            "auto_mitigation": (
                "When user mods/scripts are disabled (e.g. EnableMods=0), no-op the lua_gc IAT entry "
                "and verify zero parity impact across multi-floor replays."
            ),
        })

    # 13. Headless 2D keyframe/skeletal sprite visual-layer stepping overhead (ANM2 / Spine / Flash)
    #     Common engine bottleneck: even with rendering skipped, ANM2::StepToFrame
    #     executed ~795k calls/run to ANM2::UpdateLayerFrame updating purely visual layer keyframes.
    anim_sigs_found: list[str] = []
    if raw_bytes:
        for sig in (b".anm2", b"LayerAnimation", b"NullAnimation", b"RootAnimation", b"spAnimationState", b"dragonBones", b".scml"):
            if sig in raw_bytes:
                anim_sigs_found.append(sig.decode("ascii", errors="ignore"))
    if len(anim_sigs_found) >= 2:
        problems.append({
            "id": "headless_sprite_visual_layer_stepping",
            "severity": "medium",
            "evidence": {"embedded_sprite_anim_signatures": anim_sigs_found},
            "auto_mitigation": (
                "Bypass visual sprite layer keyframe stepping (e.g. ANM2::UpdateLayerFrame / visual-layer loop) "
                "and cosmetic sprite-set helpers while strictly preserving exact frame counters, event triggers "
                "(UpdateEvents), and null-bone/hitbox transforms (UpdateNull)."
            ),
        })

    # 14. Headless OpenGL FBO / Texture CPU Readback Gameplay-Collision Coupling (glReadPixels / glGetTexImage)
    #     Common engine bottleneck: Some OpenGL engines call glReadPixels on an FBO during gameplay collision checks
    #     textures to test Boss Creep puddle damage; stubbing glReadPixels to a no-op silently broke gameplay
    #     collision parity. Solved with a bounded Zero-GPU 48 MiB LRU CPU Texture Shadow (0 NVIDIA DLLs!).
    gl_readback_syms = sorted(all_symbols & {"glReadPixels", "glGetTexImage"})
    gl_readback_strings: list[str] = []
    if raw_bytes:
        for sig in (b"glReadPixels", b"glGetTexImage", b"glFramebufferTexture2D"):
            if sig in raw_bytes:
                gl_readback_strings.append(sig.decode("ascii", errors="ignore"))
    if gl_readback_syms or len(gl_readback_strings) >= 2:
        problems.append({
            "id": "headless_gl_readback_gameplay_collision",
            "severity": "high",
            "evidence": {
                "gl_readback_imports": gl_readback_syms,
                "gl_readback_strings": gl_readback_strings,
            },
            "auto_mitigation": (
                "Never stub glReadPixels/glGetTexImage as silent no-ops when FBOs/textures may be queried by "
                "gameplay collision (e.g. floor creep/alpha masks). Implement a bounded Zero-GPU LRU CPU texture "
                "shadow (glTexImage2D/glTexSubImage2D/glFramebufferTexture2D -> glReadPixels/glGetTexImage) "
                "so headless simulation keeps 100% pixel-exact collision parity with 0 GPU/NVIDIA DLLs loaded."
            ),
        })

    # 15. Online SDK / Co-op Command-Thread busy-spin starvation on single-core pinned workers
    online_sdk_sigs: list[str] = []
    if raw_bytes:
        for sig in (b"epiconlineservices", b"Command thread is already initialized", b"EOSSDK"):
            if sig in raw_bytes:
                online_sdk_sigs.append(sig.decode("ascii", errors="ignore"))
    if online_sdk_sigs and any(p["id"] == "multithreaded_engine" for p in problems):
        problems.append({
            "id": "online_sdk_command_thread_spin",
            "severity": "high",
            "evidence": {
                "online_sdk_signatures": online_sdk_sigs,
            },
            "auto_mitigation": (
                "Offline headless single-core-pinned workers suffer 40-50% CPU theft when embedded Online SDK "
                "command threads (e.g. Epic Online Services) busy-spin on CriticalSection queues. Hook the "
                "offline command-thread entry to Sleep(500) (verified prologue guard) and demote non-main threads "
                "to THREAD_PRIORITY_IDLE while promoting the simulation main thread to ABOVE_NORMAL."
            ),
        })

    return problems


def discover_binary(
    exe_path: Path | str,
    *,
    max_deep_inspect: int = 300,
    dynamic_probe_data: dict[str, Any] | None = None,
) -> DiscoveryManifest:
    """Perform automated static (+ optional dynamic probe) discovery on any 32-bit x86 PE32."""
    t0 = time.perf_counter()
    path = Path(exe_path).resolve()
    raw = path.read_bytes()
    exe_sha256 = hashlib.sha256(raw).hexdigest()

    pe = pefile.PE(data=raw, fast_load=False)
    try:
        if pe.FILE_HEADER.Machine != 0x14C or pe.OPTIONAL_HEADER.Magic != 0x10B:
            raise ValueError(f"Discovery requires 32-bit x86 PE32 executable: {path}")

        image_base = int(pe.OPTIONAL_HEADER.ImageBase)
        size_of_image = int(pe.OPTIONAL_HEADER.SizeOfImage)
        entry_rva = int(pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        dll_chars = int(pe.OPTIONAL_HEADER.DllCharacteristics)
        has_debug = (
            len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 6
            and pe.OPTIONAL_HEADER.DATA_DIRECTORY[6].Size > 0
        )
        has_pdb_symbols = any(
            getattr(d.struct, "Type", 0) == 2  # IMAGE_DEBUG_TYPE_CODEVIEW
            for d in getattr(pe, "DIRECTORY_ENTRY_DEBUG", ())
        )

        is_signed = (
            len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 4
            and pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size > 0
        )

        binary_info = {
            "path": str(path),
            "filename": path.name,
            "sha256": exe_sha256,
            "file_size_bytes": len(raw),
            "machine": "x86_32",
            "image_base": hex(image_base),
            "size_of_image": size_of_image,
            "entry_point_rva": hex(entry_rva),
            "entry_point_va": hex(image_base + entry_rva),
            "aslr_enabled": bool(dll_chars & 0x0040),
            "is_authenticode_signed": is_signed,
            "has_debug_directory": has_debug,
            "has_pdb_symbols": has_pdb_symbols,
            "subsystem": int(pe.OPTIONAL_HEADER.Subsystem),
        }

        # 1. Sections inventory
        sections: list[dict[str, Any]] = []
        writable_va_ranges: list[tuple[int, int]] = []
        code_sections: list[tuple[int, bytes]] = []
        rdata_blobs: list[bytes] = []

        for s in pe.sections:
            name = s.Name.rstrip(b"\0").decode("ascii", errors="replace")
            chars = int(s.Characteristics)
            readable = bool(chars & 0x40000000)
            writable = bool(chars & 0x80000000)
            executable = bool(chars & 0x20000000)
            vaddr = int(s.VirtualAddress)
            vsize = int(s.Misc_VirtualSize)
            rsize = int(s.SizeOfRawData)
            sections.append({
                "name": name,
                "virtual_address": hex(vaddr),
                "va": hex(image_base + vaddr),
                "virtual_size": vsize,
                "raw_size": rsize,
                "readable": readable,
                "writable": writable,
                "executable": executable,
                "is_writable_data": writable and not executable and name != ".irref",
            })
            if writable and not executable and name != ".irref" and vsize > 0:
                writable_va_ranges.append((image_base + vaddr, image_base + vaddr + vsize))
            if executable and rsize > 0:
                code_sections.append((vaddr, s.get_data()))
            if not executable and not writable and rsize > 0:
                rdata_blobs.append(s.get_data())

        # 2. Exports inventory
        exports: list[dict[str, Any]] = []
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                exports.append({
                    "name": exp.name.decode("ascii", errors="replace") if exp.name else None,
                    "ordinal": int(exp.ordinal),
                    "rva": hex(int(exp.address)),
                })

        # 3. Imports inventory & categorization
        imports_by_dll: dict[str, list[dict[str, Any]]] = {}
        import_categories: dict[str, list[dict[str, Any]]] = {
            "graphics": [],
            "audio": [],
            "timing_framelimiter": [],
            "input": [],
            "window_os": [],
            "storage_io": [],
            "other": [],
        }
        iat_va_map: dict[int, dict[str, Any]] = {}

        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            for group in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = group.dll.decode("ascii", errors="replace")
                dll_entries = []
                for imp in group.imports:
                    sym = imp.name.decode("ascii", errors="replace") if imp.name else None
                    cat = categorize_import(dll_name, sym)
                    iat_va = int(imp.address)
                    entry = {
                        "dll": dll_name,
                        "symbol": sym,
                        "ordinal": imp.ordinal,
                        "iat_va": hex(iat_va),
                        "iat_rva": hex(iat_va - image_base),
                        "category": cat,
                    }
                    dll_entries.append(entry)
                    import_categories[cat].append(entry)
                    iat_va_map[iat_va] = entry
                imports_by_dll[dll_name] = dll_entries

        # Check for dynamically resolved OpenGL symbols (GLEW/GLAD/wglGetProcAddress) in .rdata
        rdata_all = b"\x00".join(rdata_blobs)
        gl_strings = sorted({
            m.group(0).decode("ascii")
            for m in re.finditer(rb"\bgl[A-Z][A-Za-z0-9]{4,40}\b", rdata_all)
        })
        has_wgl_get_proc = any(
            e["symbol"] == "wglGetProcAddress" for e in import_categories["window_os"]
        )
        dynamic_gl_loader = has_wgl_get_proc and len(gl_strings) >= 5

        # 4. Primary code section static analysis
        if not code_sections:
            raise ValueError("PE executable has no executable code section")
        text_rva, text_bytes = max(code_sections, key=lambda pair: len(pair[1]))
        func_starts, call_graph, iat_by_func = _scan_text_structure(
            text_bytes, text_rva, image_base, entry_rva, iat_va_map
        )

        # Build reverse call graph (callees -> callers) and function end RVAs
        func_end_map: dict[int, int] = {}
        text_end_rva = text_rva + len(text_bytes)
        for i, f_rva in enumerate(func_starts):
            nxt = func_starts[i + 1] if i + 1 < len(func_starts) else text_end_rva
            func_end_map[f_rva] = min(nxt, text_end_rva)

        in_degree: Counter[int] = Counter()
        for caller, callees in call_graph.items():
            for c in set(callees):
                in_degree[c] += 1

        # Build dynamic probe caller boost map if live probe data was supplied
        dynamic_hot_funcs: Counter[int] = Counter()
        dynamic_func_apis: dict[int, Counter[str]] = defaultdict(Counter)
        if dynamic_probe_data:
            for item in dynamic_probe_data.get("caller_hits", []):
                caller_rva = int(item["caller_rva"], 16) if isinstance(item["caller_rva"], str) else int(item["caller_rva"])
                if text_rva <= caller_rva < text_end_rva:
                    fn = func_starts[max(0, bisect_right(func_starts, caller_rva) - 1)]
                    cnt = int(item.get("count", 1))
                    dynamic_hot_funcs[fn] += cnt
                    dynamic_func_apis[fn][item.get("symbol", "unknown")] += cnt

        # Summarize per-function IAT categories
        func_cat_counts: dict[int, Counter[str]] = {}
        for fn, xrefs in iat_by_func.items():
            c: Counter[str] = Counter()
            for x in xrefs:
                c[x["category"]] += 1
            func_cat_counts[fn] = c

        # Identify which functions have interesting static/dynamic signals for deep Capstone disassembly
        interesting: set[int] = set()
        for fn, cats in func_cat_counts.items():
            if cats["timing_framelimiter"] or cats["graphics"] or cats["audio"] or cats["input"]:
                interesting.add(fn)
                # Also inspect direct callees & callers of timing/input/render functions!
                for callee in call_graph.get(fn, ()):
                    interesting.add(callee)
        for fn in dynamic_hot_funcs:
            interesting.add(fn)
            for callee in call_graph.get(fn, ()):
                interesting.add(callee)

        # Also add top high-fanout functions (catches monolithic Update() in large monolithic game engines)
        by_fanout = sorted(
            func_starts,
            key=lambda fn: (len(set(call_graph.get(fn, ()))), func_end_map[fn] - fn),
            reverse=True,
        )
        for fn in by_fanout[:80]:
            interesting.add(fn)

        # Cap deep Capstone set sensibly while prioritizing highest-signal functions
        if len(interesting) > max_deep_inspect:
            def _priority(fn: int) -> tuple[int, int, int]:
                cats = func_cat_counts.get(fn, Counter())
                sig = (
                    dynamic_hot_funcs.get(fn, 0) * 10
                    + cats["timing_framelimiter"] * 50
                    + cats["input"] * 40
                    + cats["graphics"] * 15
                    + cats["audio"] * 15
                )
                return (sig, len(set(call_graph.get(fn, ()))), func_end_map[fn] - fn)

            interesting_list = sorted(interesting, key=_priority, reverse=True)[:max_deep_inspect]
        else:
            interesting_list = sorted(interesting)

        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True

        features: dict[int, dict[str, Any]] = {}
        for fn in interesting_list:
            feat = _disasm_function_features(
                md,
                text_bytes,
                text_rva,
                image_base,
                fn,
                func_end_map[fn],
                writable_va_ranges,
            )
            cats = func_cat_counts.get(fn, Counter())
            feat["iat_categories"] = dict(cats)
            feat["iat_symbols"] = sorted({x["symbol"] for x in iat_by_func.get(fn, ()) if x["symbol"]})
            feat["unique_callees"] = len(set(call_graph.get(fn, ())))
            feat["in_degree"] = int(in_degree.get(fn, 0))
            feat["dynamic_hits"] = int(dynamic_hot_funcs.get(fn, 0))
            feat["dynamic_apis"] = dict(dynamic_func_apis.get(fn, {}))
            features[fn] = feat

        # 5. Classify Render, Audio, Input, Game-Loop, and Tick/Update candidates
        render_candidates: list[dict[str, Any]] = []
        audio_candidates: list[dict[str, Any]] = []
        input_candidates: list[dict[str, Any]] = []

        render_set: set[int] = set()
        audio_set: set[int] = set()
        input_set: set[int] = set()

        for fn, feat in features.items():
            cats = func_cat_counts.get(fn, Counter())
            syms = set(feat["iat_symbols"])
            gl_cnt = cats["graphics"]
            al_cnt = cats["audio"]
            inp_cnt = cats["input"]

            if gl_cnt >= 2 or (gl_cnt >= 1 and "SwapBuffers" not in syms):
                score = gl_cnt * 10 + feat["dynamic_hits"] * 2
                render_candidates.append({
                    **feat,
                    "role": "render",
                    "score": score,
                    "reason": f"calls {gl_cnt} graphics APIs ({', '.join(s for s in feat['iat_symbols'] if s.startswith('gl'))[:80]})",
                })
                if gl_cnt >= 3:
                    render_set.add(fn)

            if al_cnt >= 1:
                score = al_cnt * 10 + feat["dynamic_hits"]
                audio_candidates.append({
                    **feat,
                    "role": "audio",
                    "score": score,
                    "reason": f"calls {al_cnt} audio APIs",
                })
                audio_set.add(fn)

            key_poll_syms = syms & {"GetAsyncKeyState", "GetKeyState", "GetKeyboardState", "XInputGetState", "GetRawInputData"}
            if key_poll_syms or (inp_cnt >= 1 and cats["timing_framelimiter"] == 0):
                score = len(key_poll_syms) * 30 + inp_cnt * 12 + feat["writable_global_refs"] * 3 + feat["dynamic_hits"]
                input_candidates.append({
                    **feat,
                    "role": "input",
                    "score": score,
                    "reason": f"calls input APIs ({', '.join(sorted(syms & INPUT_SYMBOLS))}) with {feat['writable_global_refs']} writable global refs",
                })
                if key_poll_syms:
                    input_set.add(fn)

        render_candidates.sort(key=lambda r: r["score"], reverse=True)
        audio_candidates.sort(key=lambda r: r["score"], reverse=True)
        input_candidates.sort(key=lambda r: r["score"], reverse=True)

        # Game-Loop candidates: loops + timing/framelimiter + input + calls render/state callees
        game_loop_candidates: list[dict[str, Any]] = []
        game_loop_rvas: list[int] = []
        for fn, feat in features.items():
            cats = func_cat_counts.get(fn, Counter())
            syms = set(feat["iat_symbols"])
            callees = set(call_graph.get(fn, ()))
            calls_render = bool(callees & render_set) or cats["graphics"] > 0
            calls_input = bool(callees & input_set) or cats["input"] > 0
            has_swap = "SwapBuffers" in syms or "SDL_GL_SwapWindow" in syms
            has_sleep = "Sleep" in syms or "SleepEx" in syms or "SDL_Delay" in syms
            has_qpc = "QueryPerformanceCounter" in syms or "timeGetTime" in syms or "GetTickCount" in syms
            has_peek = bool(syms & {"PeekMessageA", "PeekMessageW", "GetMessageA", "GetMessageW", "SDL_PollEvent"})

            score = 0
            reasons = []
            if feat["has_loop"]:
                score += 25 + min(feat["back_edges"] * 3, 20)
                reasons.append(f"loop({feat['back_edges']} back-edges)")
            if has_swap:
                score += 45
                reasons.append("calls SwapBuffers")
            if has_sleep:
                score += 25
                reasons.append("calls Sleep/framelimiter")
            if has_qpc:
                score += 20
                reasons.append("calls QPC/timer")
            if has_peek:
                score += 25
                reasons.append("polls Win32 message queue")
            if calls_render:
                score += 25
                reasons.append("invokes render callee")
            if calls_input:
                score += 20
                reasons.append("invokes input polling")
            if feat["dynamic_hits"] > 0:
                score += min(feat["dynamic_hits"], 40)
                reasons.append(f"live_hits={feat['dynamic_hits']}")

            if score >= 55:
                game_loop_candidates.append({
                    **feat,
                    "role": "game_loop",
                    "score": score,
                    "callees_hex": [hex(c) for c in sorted(callees)[:20]],
                    "reason": "; ".join(reasons),
                })

        game_loop_candidates.sort(key=lambda r: r["score"], reverse=True)
        game_loop_rvas = [int(c["rva"], 16) for c in game_loop_candidates[:5]]

        # Tick / Update candidates:
        #   (A) Non-render/non-audio/non-input callees of top game-loop candidates with state writes
        #   (B) High-fanout state-updating simulation functions (covers large monolithic game binaries)
        loop_callee_set: set[int] = set()
        for gl_fn in game_loop_rvas[:3]:
            for callee in call_graph.get(gl_fn, ()):
                loop_callee_set.add(callee)

        tick_candidates: list[dict[str, Any]] = []
        for fn, feat in features.items():
            if fn in render_set or fn in audio_set or fn in input_set:
                continue
            cats = func_cat_counts.get(fn, Counter())
            if cats["graphics"] >= 2 or cats["window_os"] >= 3:
                continue
            called_by_loop = fn in loop_callee_set
            # Skip tiny helpers unless directly called by the game loop
            if not called_by_loop and feat["size_bytes"] < 400:
                continue
            score = 0
            reasons = []
            if called_by_loop:
                score += 80
                reasons.append("direct callee of top game_loop candidate")
            if feat["writable_global_refs"] > 0:
                score += min(feat["writable_global_refs"] * 6, 48)
                reasons.append(f"touches {feat['writable_global_refs']} writable globals")
            if feat["has_loop"]:
                score += 20 + min(feat["back_edges"] * 2, 20)
                reasons.append(f"entity/sim loops({feat['back_edges']})")
            if feat["unique_callees"] >= 5:
                score += min(feat["unique_callees"] * 2, 60)
                reasons.append(f"high call fanout({feat['unique_callees']} callees)")
            if feat["size_bytes"] >= 1000:
                score += min(feat["size_bytes"] // 250, 35)
                reasons.append(f"body={feat['size_bytes']}B")
            if cats["timing_framelimiter"] == 0 and cats["graphics"] == 0 and cats["input"] == 0:
                score += 25
                reasons.append("pure CPU simulation (0 GL/Win32 I/O)")

            if score >= 65:
                tick_candidates.append({
                    **feat,
                    "role": "tick_update",
                    "called_by_game_loop": called_by_loop,
                    "score": score,
                    "reason": "; ".join(reasons),
                })

        tick_candidates.sort(key=lambda r: r["score"], reverse=True)

        # 6. Aggregate candidate state globals from top tick & input functions
        global_counter: Counter[int] = Counter()
        global_sources: dict[int, set[str]] = defaultdict(set)
        for role_label, cands in (("tick", tick_candidates[:5]), ("input", input_candidates[:3])):
            for cand in cands:
                for g in cand.get("top_writable_globals", []):
                    gva = int(g["va"], 16)
                    global_counter[gva] += int(g["refs"])
                    global_sources[gva].add(f"{role_label}@{cand['rva']}")

        state_global_candidates = [
            {
                "va": hex(va),
                "rva": hex(va - image_base),
                "total_refs": cnt,
                "referenced_by": sorted(global_sources[va]),
            }
            for va, cnt in global_counter.most_common(20)
        ]

        # 7. Auto-generate Draft Adapter Manifest
        has_gl_iat = any(e["dll"].lower() == "opengl32.dll" for e in import_categories["graphics"])
        has_d3d9 = any(e["dll"].lower().startswith("d3d9") for e in import_categories["graphics"])
        has_d3d11 = any(e["dll"].lower().startswith("d3d11") for e in import_categories["graphics"])
        has_al_iat = any(e["dll"].lower() == "openal32.dll" for e in import_categories["audio"])
        has_dsound = any(e["dll"].lower().startswith(("dsound", "xaudio2")) for e in import_categories["audio"])
        has_winmm_audio = any(e["dll"].lower() == "winmm.dll" for e in import_categories["audio"])
        has_timing = len(import_categories["timing_framelimiter"]) > 0
        has_dinput = any(e["dll"].lower().startswith("dinput") for e in import_categories["input"])
        has_xinput = any(e["dll"].lower().startswith("xinput") for e in import_categories["input"])

        if has_d3d9:
            graphics_api = "d3d9"
            graphics_header = "d3d9_headless_stubs.h"
        elif has_d3d11:
            graphics_api = "d3d11"
            graphics_header = "d3d11_headless_stubs.h (planned)"
        elif dynamic_gl_loader:
            graphics_api = "opengl_dynamic"
            graphics_header = "gl_al_headless_stubs.h"
        elif has_gl_iat:
            graphics_api = "opengl_iat"
            graphics_header = "gl_al_headless_stubs.h"
        else:
            graphics_api = "unknown"
            graphics_header = "gl_al_headless_stubs.h"

        proxy_candidates = [
            dll for dll in imports_by_dll
            if dll.lower() in ("dinput8.dll", "xinput1_3.dll", "xinput9_1_0.dll", "dsound.dll", "version.dll")
        ]

        # 8. Automatic Problem-Class Detection (every manually solved problem class becomes auto-detected!)
        detected_problem_classes = _detect_problem_classes(
            exe_path=path,
            is_signed=is_signed,
            sections=sections,
            imports_by_dll=imports_by_dll,
            import_categories=import_categories,
            dynamic_gl_loader=dynamic_gl_loader,
            text_rva=text_rva,
            text_bytes=text_bytes,
            proxy_candidates=proxy_candidates,
            raw_bytes=raw,
        )

        draft_manifest = {
            "contract": "NativeEnvV1",
            "target_exe": path.name,
            "target_sha256": exe_sha256,
            "graphics_api": graphics_api,
            "recommended_graphics_header": graphics_header,
            "injection_strategy": "dll_proxy_or_copy_strip" if is_signed else "pe_pre_entry",
            "proxy_dll_candidates": proxy_candidates,
            "detected_problem_classes": detected_problem_classes,
            "recommended_headless_stubs": {
                "patch_gl_iat": has_gl_iat,
                "patch_gl_ptrs": dynamic_gl_loader,
                "patch_d3d9_com": has_d3d9,
                "patch_al_iat": has_al_iat or has_winmm_audio,
                "patch_dsound_xaudio": has_dsound,
                "patch_dinput_xinput": has_dinput or has_xinput,
                "patch_timing": has_timing,
                "destroy_gl_ctx": has_gl_iat or dynamic_gl_loader,
            },
            "framelimiter_apis_detected": sorted({e["symbol"] for e in import_categories["timing_framelimiter"] if e["symbol"]}),
            "input_apis_detected": sorted({e["symbol"] for e in import_categories["input"] if e["symbol"]}),
            "top_game_loop_rva": game_loop_candidates[0]["rva"] if game_loop_candidates else None,
            "top_tick_rva": tick_candidates[0]["rva"] if tick_candidates else None,
            "top_render_rva": render_candidates[0]["rva"] if render_candidates else None,
            "top_input_rva": input_candidates[0]["rva"] if input_candidates else None,
            "dirty_snapshot_recommended_flags": (
                "NA_SNAP_TRACK_EXE_DATA (owner_tid + barrier)"
                if any(pc["id"] == "multithreaded_engine" for pc in detected_problem_classes)
                else "NA_SNAP_TRACK_EXE_DATA | NA_SNAP_TRACK_PRIVATE_HEAPS"
            ),
        }

        elapsed = round(time.perf_counter() - t0, 4)
        return DiscoveryManifest(
            binary_info=binary_info,
            sections=sections,
            exports=exports,
            imports_by_dll=imports_by_dll,
            import_categories=import_categories,
            dynamic_gl_loader_detected=dynamic_gl_loader,
            dynamic_gl_symbols_in_rdata=gl_strings[:50],
            function_stats={
                "text_rva": hex(text_rva),
                "text_size_bytes": len(text_bytes),
                "recovered_functions": len(func_starts),
                "functions_with_iat_xrefs": len(iat_by_func),
                "capstone_inspected_functions": len(features),
            },
            game_loop_candidates=game_loop_candidates[:10],
            tick_candidates=tick_candidates[:15],
            render_candidates=render_candidates[:10],
            audio_candidates=audio_candidates[:10],
            input_candidates=input_candidates[:10],
            state_global_candidates=state_global_candidates,
            dynamic_probe=dynamic_probe_data,
            draft_adapter_manifest=draft_manifest,
            analysis_time_s=elapsed,
        )
    finally:
        pe.close()


# ============================================================================
# Dynamic Live IAT Trace Probe (100% generic x86 probe DLL)
# ============================================================================
_DYNAMIC_PROBE_DLL_C = r"""
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include "gl_al_headless_stubs.h"

#pragma intrinsic(_ReturnAddress)

#define MAX_EVENTS 128

typedef struct ProbeHit {
    const char *symbol;
    uintptr_t caller_rva;
    volatile LONG count;
} ProbeHit;

static ProbeHit g_hits[MAX_EVENTS];
static volatile LONG g_hit_len = 0;
static uintptr_t g_exe_base = 0;
static DWORD g_start_ms = 0;
static DWORD g_limit_ms = 600;
static wchar_t g_out_path[MAX_PATH];
static volatile LONG g_dumped = 0;

static BOOL (WINAPI *p_SwapBuffers)(HDC) = NULL;
static void (WINAPI *p_Sleep)(DWORD) = NULL;
static BOOL (WINAPI *p_QPC)(LARGE_INTEGER *) = NULL;
static SHORT (WINAPI *p_GetAsyncKeyState)(int) = NULL;
static BOOL (WINAPI *p_PeekMessageA)(LPMSG, HWND, UINT, UINT, UINT) = NULL;
static void (WINAPI *p_glClear)(unsigned) = NULL;
static void (WINAPI *p_glBegin)(unsigned) = NULL;

static void dump_and_exit(void) {
    FILE *f;
    LONG i, n;
    if (InterlockedCompareExchange(&g_dumped, 1, 0) != 0) return;
    n = g_hit_len;
    if (n > MAX_EVENTS) n = MAX_EVENTS;
    f = _wfopen(g_out_path, L"w");
    if (f) {
        fprintf(f, "{\"caller_hits\": [\n");
        for (i = 0; i < n; ++i) {
            fprintf(f, "  {\"symbol\": \"%s\", \"caller_rva\": \"0x%x\", \"count\": %ld}%s\n",
                    g_hits[i].symbol, (unsigned)g_hits[i].caller_rva, (long)g_hits[i].count,
                    (i + 1 < n) ? "," : "");
        }
        fprintf(f, "]}\n");
        fclose(f);
    }
    ExitProcess(0);
}

static void record_hit(const char *sym, void *ret_addr) {
    uintptr_t rva = ((uintptr_t)ret_addr > g_exe_base) ? ((uintptr_t)ret_addr - g_exe_base) : 0u;
    LONG i, n = g_hit_len;
    if (rva < 0x10000000u) {
        for (i = 0; i < n && i < MAX_EVENTS; ++i) {
            if (g_hits[i].caller_rva == rva && strcmp(g_hits[i].symbol, sym) == 0) {
                InterlockedIncrement(&g_hits[i].count);
                goto check_time;
            }
        }
        i = InterlockedIncrement(&g_hit_len) - 1;
        if (i < MAX_EVENTS) {
            g_hits[i].symbol = sym;
            g_hits[i].caller_rva = rva;
            g_hits[i].count = 1;
        }
    }
check_time:
    if (GetTickCount() - g_start_ms >= g_limit_ms) {
        dump_and_exit();
    }
}

static BOOL WINAPI hook_SwapBuffers(HDC hdc) {
    record_hit("SwapBuffers", _ReturnAddress());
    return p_SwapBuffers ? p_SwapBuffers(hdc) : TRUE;
}
static void WINAPI hook_Sleep(DWORD ms) {
    record_hit("Sleep", _ReturnAddress());
    if (p_Sleep) p_Sleep(ms > 2u ? 2u : ms);
}
static BOOL WINAPI hook_QPC(LARGE_INTEGER *lp) {
    record_hit("QueryPerformanceCounter", _ReturnAddress());
    return p_QPC ? p_QPC(lp) : FALSE;
}
static SHORT WINAPI hook_GetAsyncKeyState(int vkey) {
    record_hit("GetAsyncKeyState", _ReturnAddress());
    return p_GetAsyncKeyState ? p_GetAsyncKeyState(vkey) : 0;
}
static BOOL WINAPI hook_PeekMessageA(LPMSG m, HWND h, UINT a, UINT b, UINT c) {
    record_hit("PeekMessageA", _ReturnAddress());
    return p_PeekMessageA ? p_PeekMessageA(m, h, a, b, c) : FALSE;
}
static void WINAPI hook_glClear(unsigned mask) {
    record_hit("glClear", _ReturnAddress());
    if (p_glClear) p_glClear(mask);
}
static void WINAPI hook_glBegin(unsigned mode) {
    record_hit("glBegin", _ReturnAddress());
    if (p_glBegin) p_glBegin(mode);
}

static DWORD WINAPI watchdog_thread(LPVOID param) {
    (void)param;
    Sleep(g_limit_ms + 300u);
    dump_and_exit();
    return 0;
}

__declspec(dllexport) unsigned __cdecl NGRLBootstrap(void) {
    HMODULE exe = GetModuleHandleW(NULL);
    wchar_t ms_buf[32];
    g_exe_base = (uintptr_t)exe;
    g_start_ms = GetTickCount();
    if (!GetEnvironmentVariableW(L"NA_PROBE_OUT", g_out_path, MAX_PATH)) {
        wcscpy_s(g_out_path, MAX_PATH, L"probe_trace.json");
    }
    if (GetEnvironmentVariableW(L"NA_PROBE_MS", ms_buf, 32) > 0) {
        int v = _wtoi(ms_buf);
        if (v >= 100 && v <= 10000) g_limit_ms = (DWORD)v;
    }
    na_patch_iat_entry(exe, "GDI32.dll", "SwapBuffers", (void *)hook_SwapBuffers, (void **)&p_SwapBuffers);
    na_patch_iat_entry(exe, "KERNEL32.dll", "Sleep", (void *)hook_Sleep, (void **)&p_Sleep);
    na_patch_iat_entry(exe, "KERNEL32.dll", "QueryPerformanceCounter", (void *)hook_QPC, (void **)&p_QPC);
    na_patch_iat_entry(exe, "USER32.dll", "GetAsyncKeyState", (void *)hook_GetAsyncKeyState, (void **)&p_GetAsyncKeyState);
    na_patch_iat_entry(exe, "USER32.dll", "PeekMessageA", (void *)hook_PeekMessageA, (void **)&p_PeekMessageA);
    na_patch_iat_entry(exe, "opengl32.dll", "glClear", (void *)hook_glClear, (void **)&p_glClear);
    na_patch_iat_entry(exe, "opengl32.dll", "glBegin", (void *)hook_glBegin, (void **)&p_glBegin);
    CreateThread(NULL, 0, watchdog_thread, NULL, 0, NULL);
    return 0x4E47524Cu;
}
"""


def run_dynamic_iat_probe(
    exe_path: Path | str,
    *,
    work_dir: Path | str | None = None,
    probe_duration_ms: int = 500,
    timeout_s: float = 15.0,
) -> dict[str, Any]:
    """Run the 100% generic dynamic IAT call-frequency probe on a temporary patched copy of exe_path."""
    src = Path(exe_path).resolve()
    cleanup_tmp = work_dir is None
    base_dir = Path(tempfile.mkdtemp(prefix="na_probe_")) if cleanup_tmp else Path(work_dir).resolve()
    base_dir.mkdir(parents=True, exist_ok=True)

    try:
        probe_c = base_dir / "na_probe_dll.c"
        probe_c.write_text(_DYNAMIC_PROBE_DLL_C, encoding="ascii")
        dll_path = base_dir / "ngrl_worker.dll"
        compile_x86_dll([probe_c], dll_path, build_dir=base_dir)

        patched_exe = base_dir / f"{src.stem}.probe.exe"
        patch_pe_for_worker(src, patched_exe, disable_aslr=True)
        out_json = base_dir / "probe_trace.json"
        if out_json.exists():
            out_json.unlink()

        env = dict(os.environ)
        env["NA_PROBE_OUT"] = str(out_json)
        env["NA_PROBE_MS"] = str(probe_duration_ms)

        t0 = time.perf_counter()
        proc = subprocess.Popen(
            [str(patched_exe)],
            cwd=base_dir,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=0x08000000,  # CREATE_NO_WINDOW
        )
        try:
            proc.wait(timeout=timeout_s)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        if not out_json.is_file():
            return {"ok": False, "elapsed_ms": elapsed_ms, "caller_hits": [], "api_totals": {}}

        data = json.loads(out_json.read_text(encoding="utf-8"))
        hits = data.get("caller_hits", [])
        totals: Counter[str] = Counter()
        for h in hits:
            totals[h["symbol"]] += int(h["count"])
        return {
            "ok": True,
            "probe_duration_ms": probe_duration_ms,
            "elapsed_ms": elapsed_ms,
            "caller_hits": sorted(hits, key=lambda x: int(x["count"]), reverse=True),
            "api_totals": dict(totals),
        }
    finally:
        if cleanup_tmp:
            shutil.rmtree(base_dir, ignore_errors=True)
def cli_main() -> int:
    """CLI entry point (`ngrl-discover`) for static + optional dynamic PE32 game discovery."""
    import argparse

    ap = argparse.ArgumentParser(
        prog="ngrl-discover",
        description="Inspect a 32-bit x86 Windows game executable and emit a DiscoveryManifest JSON.",
    )
    ap.add_argument("exe", type=Path, help="Path to a 32-bit x86 Windows .exe")
    ap.add_argument("--out", type=Path, default=None, help="Optional output JSON path")
    ap.add_argument(
        "--dynamic-probe",
        action="store_true",
        help="Also run a brief dynamic IAT frequency probe on a temporary copy",
    )
    ap.add_argument("--probe-ms", type=int, default=500, help="Dynamic probe duration in ms")
    args = ap.parse_args()

    manifest = discover_binary(args.exe)
    if args.dynamic_probe:
        manifest.dynamic_probe = run_dynamic_iat_probe(args.exe, probe_duration_ms=args.probe_ms)

    if args.out is not None:
        manifest.save_json(args.out)
        print(f"Saved DiscoveryManifest -> {args.out}")
    else:
        draft = manifest.draft_adapter_manifest
        print(f"Binary:           {args.exe.name} ({manifest.binary_info.get('machine')})")
        print(f"Graphics API:     {draft.get('graphics_api')}")
        print(f"Injection mode:   {draft.get('injection_strategy')}")
        print(f"Functions found:  {manifest.function_stats.get('recovered_functions', 0)}")
        print(f"Framelimiters:    {draft.get('framelimiter_apis_detected', [])}")
        pcs = [p["id"] for p in draft.get("detected_problem_classes", [])]
        print(f"Problem classes:  {pcs}")
        print(f"Top loop cands:   {[c['rva'] for c in manifest.game_loop_candidates[:5]]}")
        print(f"Top tick cands:   {[c['rva'] for c in manifest.tick_candidates[:5]]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(cli_main())
