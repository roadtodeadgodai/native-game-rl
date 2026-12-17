"""MSVC x86/x64 compiler discovery helper (no global environment mutations)."""
from __future__ import annotations

import json
import os
from pathlib import Path
import tempfile


def _msvc_cache_path(arch: str) -> Path:
    return Path(tempfile.gettempdir()) / f"ngrl-msvc-{arch}-env-v1.json"


def _load_cached_msvc(arch: str) -> tuple[dict[str, str], Path] | None:
    path = _msvc_cache_path(arch)
    try:
        data = json.loads(path.read_bytes())
        if type(data) is not dict or data.get("schema") != f"ngrl-msvc-{arch}-env-v1":
            return None
        raw = data.get("raw")
        compiler_str = data.get("compiler")
        stat_pair = data.get("compiler_stat")
        if (
            type(raw) is not dict
            or type(compiler_str) is not str
            or type(stat_pair) is not list
            or len(stat_pair) != 2
            or any(type(k) is not str or type(v) is not str for k, v in raw.items())
        ):
            return None
        compiler = Path(compiler_str)
        if not compiler.is_file():
            return None
        st = compiler.stat()
        if [st.st_size, st.st_mtime_ns] != stat_pair:
            return None
        for key in ("INCLUDE", "LIB"):
            entries = [d for d in raw.get(key, "").split(os.pathsep) if d]
            if not entries or not all(Path(d).is_dir() for d in entries):
                return None
        return raw, compiler
    except (OSError, ValueError):
        return None


def _save_cached_msvc(arch: str, raw: dict[str, str], compiler: Path) -> None:
    path = _msvc_cache_path(arch)
    temporary = None
    try:
        st = compiler.stat()
        payload = json.dumps(
            {
                "schema": f"ngrl-msvc-{arch}-env-v1",
                "compiler": str(compiler),
                "compiler_stat": [st.st_size, st.st_mtime_ns],
                "raw": raw,
            },
            sort_keys=True,
        ).encode("utf-8")
        with tempfile.NamedTemporaryFile(
            dir=path.parent, prefix=f".msvc-{arch}-", suffix=".tmp", delete=False
        ) as stream:
            temporary = Path(stream.name)
            stream.write(payload)
            stream.flush()
        os.replace(temporary, path)
    except OSError:
        if temporary is not None and temporary.exists():
            try:
                temporary.unlink()
            except OSError:
                pass


def _discover_msvc(arch: str) -> tuple[dict[str, str], Path]:
    cached = _load_cached_msvc(arch)
    if cached is not None:
        raw, compiler = cached
    else:
        from setuptools import msvc

        discover = getattr(msvc, "msvc14_get_vc_env", None)
        if discover is None:
            from setuptools._distutils._msvccompiler import _get_vc_env

            discover = _get_vc_env
        raw = {key.upper(): value for key, value in discover(arch).items()}
        tools = Path(raw["VCTOOLSINSTALLDIR"])
        if arch == "x86":
            candidates = [
                tools / "bin/Hostx64/x86/cl.exe",
                tools / "bin/Hostx86/x86/cl.exe",
            ]
        else:
            candidates = [tools / "bin/Hostx64/x64/cl.exe"]
        compiler = next((p for p in candidates if p.is_file()), None)
        if compiler is None:
            raise RuntimeError(
                f"No usable MSVC {arch} compiler found. Install Visual Studio C++ Build Tools."
            )
        _save_cached_msvc(arch, raw, compiler)
    env = {key.upper(): value for key, value in os.environ.items()}
    env.update(raw)
    env["PATH"] = str(compiler.parent) + os.pathsep + env.get("PATH", "")
    for key in ("CL", "_CL_", "LINK", "_LINK_"):
        env.pop(key, None)
    return env, compiler


def msvc_x86_environment() -> tuple[dict[str, str], Path]:
    """Discover a 32-bit x86 MSVC build environment without mutating os.environ."""
    return _discover_msvc("x86")


def msvc_x64_environment() -> tuple[dict[str, str], Path]:
    """Discover a 64-bit x64 MSVC build environment without mutating os.environ."""
    return _discover_msvc("x64")
