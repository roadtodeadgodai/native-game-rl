"""Generic PE32 pre-entry injector, MSVC x86 builder, DLL proxy generator, and worker stager."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import struct
import subprocess
from typing import Any, Iterable

import pefile

from .pe_patch import (
    BOOTSTRAP_MAGIC,
    DEFAULT_BOOTSTRAP_SYMBOL,
    DEFAULT_DLL_NAME,
    add_pre_entry_bootstrap,
)
from .toolchain import msvc_x86_environment

C_HEADERS_DIR = Path(__file__).resolve().parent / "c_headers"


def _strip_authenticode_from_copy(raw: bytes) -> tuple[bytes, bool]:
    """Remove Authenticode security directory from a separate local PE copy (never the original)."""
    pe = pefile.PE(data=raw)
    try:
        sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
        if not sec_dir.Size:
            return raw, False
        cert_off = int(sec_dir.VirtualAddress)
        cert_sz = int(sec_dir.Size)
        buf = bytearray(raw)
        struct.pack_into("<II", buf, sec_dir.get_file_offset(), 0, 0)
        struct.pack_into("<I", buf, pe.OPTIONAL_HEADER.get_field_absolute_offset("CheckSum"), 0)
        if cert_off > 0 and cert_off + cert_sz == len(buf):
            del buf[cert_off:]
        return bytes(buf), True
    finally:
        pe.close()


def patch_pe_for_worker(
    src_exe: Path | str,
    dst_exe: Path | str,
    *,
    dll_name: str = DEFAULT_DLL_NAME,
    bootstrap_symbol: str = DEFAULT_BOOTSTRAP_SYMBOL,
    magic: int = BOOTSTRAP_MAGIC,
    disable_aslr: bool = True,
    strip_signature_on_copy: bool = True,
) -> dict[str, Any]:
    """Create a separate patched PE32 copy that loads `dll_name` before the original entrypoint.

    Never overwrites `src_exe`. For Authenticode-signed executables, strips the signature
    ONLY on the separate local worker copy before appending the `.ngrl` section.
    """
    src = Path(src_exe).resolve()
    dst = Path(dst_exe).resolve()
    if src == dst:
        raise ValueError("Refusing to overwrite original executable in-place.")
    raw = src.read_bytes()
    sig_stripped = False
    if strip_signature_on_copy:
        raw, sig_stripped = _strip_authenticode_from_copy(raw)
    patched, report = add_pre_entry_bootstrap(
        raw, dll_name=dll_name, bootstrap_symbol=bootstrap_symbol, magic=magic
    )
    aslr_cleared = False
    if disable_aslr:
        pe = pefile.PE(data=patched)
        try:
            if pe.OPTIONAL_HEADER.DllCharacteristics & 0x0040:
                pe.OPTIONAL_HEADER.DllCharacteristics &= ~0x0040
                aslr_cleared = True
            patched = pe.write()
        finally:
            pe.close()
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(patched)
    report["aslr_cleared"] = aslr_cleared
    report["signature_stripped_on_copy"] = sig_stripped
    report["patched_path"] = str(dst)
    return report


def generate_dll_proxy_def(proxy_dll_name: str, system_dll_path: Path | str) -> str:
    """Generate an MSVC `.def` file forwarding all exports of a system DLL (e.g. `dinput8.dll`).

    Enables zero-modification side-loading into signed or integrity-checked executables.
    """
    sys_path = Path(system_dll_path)
    pe = pefile.PE(str(sys_path), fast_load=True)
    try:
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]]
        )
        stem = sys_path.stem
        lines = [f"LIBRARY {proxy_dll_name}", "EXPORTS"]
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT") and pe.DIRECTORY_ENTRY_EXPORT:
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    sym = exp.name.decode("ascii", errors="ignore")
                    lines.append(f"    {sym} = C:\\Windows\\SysWOW64\\{stem}.{sym} @{exp.ordinal}")
                else:
                    lines.append(
                        f"    ORD_{exp.ordinal} = C:\\Windows\\SysWOW64\\{stem}.#{exp.ordinal} @{exp.ordinal} NONAME"
                    )
        return "\n".join(lines) + "\n"
    finally:
        pe.close()


def compile_x86_dll(
    sources: Iterable[Path | str],
    output_dll: Path | str,
    *,
    include_dirs: Iterable[Path | str] = (),
    link_libs: Iterable[str] = ("user32.lib", "gdi32.lib"),
    extra_cflags: Iterable[str] = (),
    def_file: Path | str | None = None,
    build_dir: Path | str | None = None,
    timeout_s: int = 90,
) -> Path:
    """Compile a 32-bit x86 worker DLL using the discovered MSVC x86 toolchain."""
    out = Path(output_dll).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    cwd = Path(build_dir).resolve() if build_dir is not None else out.parent
    cwd.mkdir(parents=True, exist_ok=True)

    env, compiler = msvc_x86_environment()
    inc_flags = [f"/I{C_HEADERS_DIR}"]
    for d in include_dirs:
        inc_flags.append(f"/I{Path(d).resolve()}")

    link_args = list(link_libs)
    if def_file is not None:
        link_args.insert(0, f"/DEF:{Path(def_file).resolve()}")

    cmd = [
        str(compiler),
        "/nologo",
        "/MD",
        "/O2",
        "/LD",
        "/W3",
        "/std:c11",
        "/D_CRT_SECURE_NO_WARNINGS",
        *inc_flags,
        *extra_cflags,
        *[str(Path(s).resolve()) for s in sources],
        f"/Fe{out}",
        "/link",
        *link_args,
    ]
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=timeout_s)
    if res.returncode != 0:
        stdout = res.stdout.decode("utf-8", errors="replace")
        stderr = res.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(f"MSVC x86 DLL compile failed (rc={res.returncode}):\n{stdout}\n{stderr}")
    return out


def compile_x86_exe(
    sources: Iterable[Path | str],
    output_exe: Path | str,
    *,
    include_dirs: Iterable[Path | str] = (),
    link_libs: Iterable[str] = ("user32.lib", "gdi32.lib"),
    extra_cflags: Iterable[str] = (),
    build_dir: Path | str | None = None,
    timeout_s: int = 90,
) -> Path:
    """Compile a 32-bit x86 Windows executable using MSVC (useful for demos and tests)."""
    out = Path(output_exe).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    cwd = Path(build_dir).resolve() if build_dir is not None else out.parent
    cwd.mkdir(parents=True, exist_ok=True)

    env, compiler = msvc_x86_environment()
    inc_flags = [f"/I{C_HEADERS_DIR}"]
    for d in include_dirs:
        inc_flags.append(f"/I{Path(d).resolve()}")

    cmd = [
        str(compiler),
        "/nologo",
        "/MD",
        "/O2",
        "/W3",
        "/std:c11",
        "/D_CRT_SECURE_NO_WARNINGS",
        *inc_flags,
        *extra_cflags,
        *[str(Path(s).resolve()) for s in sources],
        f"/Fe{out}",
        "/link",
        *link_libs,
    ]
    res = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=timeout_s)
    if res.returncode != 0:
        stdout = res.stdout.decode("utf-8", errors="replace")
        stderr = res.stderr.decode("utf-8", errors="replace")
        raise RuntimeError(f"MSVC x86 EXE compile failed (rc={res.returncode}):\n{stdout}\n{stderr}")
    return out


def hardlink_or_copy_tree(src: Path, dst: Path) -> None:
    """Stage read-only resource trees into isolated worker directories without duplicating disk space."""
    for root, _dirs, files in os.walk(src):
        rel = Path(root).relative_to(src)
        (dst / rel).mkdir(parents=True, exist_ok=True)
        for fn in files:
            src_f = Path(root) / fn
            dst_f = dst / rel / fn
            try:
                os.link(src_f, dst_f)
            except OSError:
                shutil.copy2(src_f, dst_f)


def stage_isolated_workers(
    patched_exe: Path | str,
    worker_dll: Path | str,
    workers_root: Path | str,
    n_workers: int,
    *,
    exe_name: str | None = None,
    dll_name: str = DEFAULT_DLL_NAME,
    extra_files: Iterable[Path | str] = (),
    resource_dirs: Iterable[tuple[Path | str, str]] = (),
) -> list[Path]:
    """Create N isolated per-worker directories with patched EXE, worker DLL, and sandboxed subdirs."""
    patched_exe = Path(patched_exe).resolve()
    worker_dll = Path(worker_dll).resolve()
    root = Path(workers_root).resolve()
    root.mkdir(parents=True, exist_ok=True)
    target_exe_name = exe_name or patched_exe.name

    roots: list[Path] = []
    for i in range(n_workers):
        wdir = root / f"w{i:02d}"
        if wdir.exists():
            shutil.rmtree(wdir, ignore_errors=True)
        wdir.mkdir(parents=True, exist_ok=True)
        for sub in ("Documents", "AppData/Roaming", "AppData/Local", "Temp"):
            (wdir / sub).mkdir(parents=True, exist_ok=True)
        shutil.copy2(patched_exe, wdir / target_exe_name)
        shutil.copy2(worker_dll, wdir / dll_name)
        for ef in extra_files:
            ep = Path(ef).resolve()
            shutil.copy2(ep, wdir / ep.name)
        for src_dir, rel_name in resource_dirs:
            hardlink_or_copy_tree(Path(src_dir).resolve(), wdir / rel_name)
        roots.append(wdir)
    return roots
