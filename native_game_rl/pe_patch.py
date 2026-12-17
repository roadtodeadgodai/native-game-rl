"""Position-independent PE32 import + pre-entry bootstrap patcher.

Appends a single `.ngrl` section to a separate copy of a 32-bit x86 Windows PE32
executable so the Windows loader maps our worker DLL and calls its bootstrap export
BEFORE the executable's original entrypoint runs (preserving all GPRs, EFLAGS,
and legacy x87/MMX/SSE state via FXSAVE/FXRSTOR).

Original sections, original RVAs, and original IAT entries remain byte-identical.
"""
from __future__ import annotations

import hashlib
import struct
from typing import Any

import pefile

DEFAULT_DLL_NAME = "ngrl_worker.dll"
DEFAULT_BOOTSTRAP_SYMBOL = "NGRLBootstrap"
BOOTSTRAP_MAGIC = 0x4E47524C  # "NGRL"


def align(value: int, boundary: int) -> int:
    return (value + boundary - 1) // boundary * boundary


def _extract_imports(pe: pefile.PE) -> list[tuple[str, list[tuple[str | int, int]]]]:
    if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        return []
    return [
        (
            d.dll.decode("ascii"),
            [
                (
                    s.name.decode("ascii") if s.name else s.ordinal,
                    s.address - pe.OPTIONAL_HEADER.ImageBase,
                )
                for s in d.imports
            ],
        )
        for d in pe.DIRECTORY_ENTRY_IMPORT
    ]


def add_bridge_import(
    data: bytes,
    *,
    dll_name: str = DEFAULT_DLL_NAME,
    bootstrap_symbol: str = DEFAULT_BOOTSTRAP_SYMBOL,
) -> tuple[bytes, dict[str, Any]]:
    """Append a loader import descriptor for `dll_name!bootstrap_symbol` to a PE32 byte buffer."""
    pe = pefile.PE(data=data)
    try:
        if pe.FILE_HEADER.Machine != 0x14C or pe.OPTIONAL_HEADER.Magic != 0x10B:
            raise ValueError("PE32 x86 executable required (Machine=0x14C, Magic=0x10B)")
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT") and any(
            d.dll.decode("ascii").lower() == dll_name.lower() for d in pe.DIRECTORY_ENTRY_IMPORT
        ):
            raise ValueError(f"import for {dll_name!r} is already present")
        for index in (4, 11):  # Security (Authenticode) and Bound-Import directories.
            if pe.OPTIONAL_HEADER.DATA_DIRECTORY[index].Size:
                raise ValueError("signed or bound-import PE must be stripped on a local copy first")
        file_alignment = pe.OPTIONAL_HEADER.FileAlignment
        section_alignment = pe.OPTIONAL_HEADER.SectionAlignment
        if file_alignment < 512 or section_alignment < 4096:
            raise ValueError("unsupported PE section/file alignment")
        slot = pe.sections[-1].get_file_offset() + 40
        first_raw = min(s.PointerToRawData for s in pe.sections if s.SizeOfRawData)
        if slot + 40 > min(first_raw, pe.OPTIONAL_HEADER.SizeOfHeaders) or any(data[slot : slot + 40]):
            raise ValueError("no unused section-header slot available in PE headers")

        rva = align(
            max(s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData) for s in pe.sections),
            section_alignment,
        )
        raw = align(len(data), file_alignment)

        existing_imps = getattr(pe, "DIRECTORY_ENTRY_IMPORT", [])
        descriptors = b"".join(
            data[d.struct.get_file_offset() : d.struct.get_file_offset() + 20]
            for d in existing_imps
        )
        descriptor_size = len(descriptors) + 40  # 1 new descriptor + 1 null terminator
        body = bytearray(descriptor_size)
        body[: len(descriptors)] = descriptors

        def append(value: bytes, alignment: int = 1) -> int:
            body.extend(b"\0" * (align(len(body), alignment) - len(body)))
            offset = len(body)
            body.extend(value)
            return rva + offset

        dll_rva = append(dll_name.encode("ascii") + b"\0")
        name_rva = append(b"\0\0" + bootstrap_symbol.encode("ascii") + b"\0", 2)
        lookup_rva = append(struct.pack("<II", name_rva, 0), 4)
        iat_rva = append(struct.pack("<II", name_rva, 0), 4)
        struct.pack_into("<IIIII", body, len(descriptors), lookup_rva, 0, 0, dll_rva, iat_rva)

        virtual_size = len(body)
        # Ensure enough padding inside the new section for the ~64-byte pre-entry stub as well.
        raw_size = align(virtual_size + 128, file_alignment)
        patched = bytearray(data)
        patched.extend(b"\0" * (raw - len(patched)))
        patched.extend(body)
        patched.extend(b"\0" * (raw_size - virtual_size))

        struct.pack_into(
            "<8sIIIIIIHHI",
            patched,
            slot,
            b".ngrl\0\0\0",
            virtual_size,
            rva,
            raw_size,
            raw,
            0,
            0,
            0,
            0,
            0xC0000040,
        )
        struct.pack_into(
            "<H",
            patched,
            pe.FILE_HEADER.get_field_absolute_offset("NumberOfSections"),
            pe.FILE_HEADER.NumberOfSections + 1,
        )
        for field_name, value in (
            ("SizeOfImage", align(rva + virtual_size, section_alignment)),
            ("SizeOfInitializedData", pe.OPTIONAL_HEADER.SizeOfInitializedData + raw_size),
            ("CheckSum", 0),
        ):
            struct.pack_into(
                "<I",
                patched,
                pe.OPTIONAL_HEADER.get_field_absolute_offset(field_name),
                value,
            )
        directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY[1]
        struct.pack_into("<II", patched, directory.get_file_offset(), rva, descriptor_size)

        check = pefile.PE(data=bytes(patched))
        try:
            sections = []
            for old, new in zip(pe.sections, check.sections):
                if old.get_data() != new.get_data() or old.VirtualAddress != new.VirtualAddress:
                    raise ValueError("original section content or RVA changed")
                sections.append(
                    {
                        "name": old.Name.rstrip(b"\0").decode("ascii", errors="replace"),
                        "rva": hex(old.VirtualAddress),
                        "raw_size": old.SizeOfRawData,
                        "sha256": hashlib.sha256(old.get_data()).hexdigest(),
                    }
                )
            original_imports = _extract_imports(pe)
            if _extract_imports(check) != [*original_imports, (dll_name, [(bootstrap_symbol, iat_rva)])]:
                raise ValueError("original imports or IAT locations changed")
            if check.OPTIONAL_HEADER.AddressOfEntryPoint != pe.OPTIONAL_HEADER.AddressOfEntryPoint:
                raise ValueError("entrypoint changed during import stage")
        finally:
            check.close()

        return bytes(patched), {
            "input_sha256": hashlib.sha256(data).hexdigest(),
            "output_sha256": hashlib.sha256(patched).hexdigest(),
            "dll": dll_name,
            "bootstrap": bootstrap_symbol,
            "new_section_rva": hex(rva),
            "new_section_raw": raw,
            "original_sections_unchanged": sections,
            "original_imports_unchanged": True,
            "entrypoint_unchanged": True,
        }
    finally:
        pe.close()


def add_pre_entry_bootstrap(
    data: bytes,
    *,
    dll_name: str = DEFAULT_DLL_NAME,
    bootstrap_symbol: str = DEFAULT_BOOTSTRAP_SYMBOL,
    magic: int = BOOTSTRAP_MAGIC,
) -> tuple[bytes, dict[str, Any]]:
    """Add a position-independent pre-entry bootstrap stub to a PE32 byte buffer.

    Calls `dll_name!bootstrap_symbol()` before the executable's original entrypoint.
    If the bootstrap does not return `magic`, executes `UD2` (fail-closed) rather
    than silently running unhooked.
    """
    patched, report = add_bridge_import(
        data, dll_name=dll_name, bootstrap_symbol=bootstrap_symbol
    )
    pe = pefile.PE(data=patched)
    try:
        section = pe.sections[-1]
        start = section.Misc_VirtualSize
        original = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        rva = section.VirtualAddress + start
        iat = next(
            imp.address - pe.OPTIONAL_HEADER.ImageBase
            for desc in pe.DIRECTORY_ENTRY_IMPORT
            if desc.dll.decode("ascii").lower() == dll_name.lower()
            for imp in desc.imports
            if imp.name == bootstrap_symbol.encode("ascii")
        )

        # Preserve entry registers, EFLAGS, and x87/MMX/SSE state. EBX is callee-saved.
        code = bytearray.fromhex("9c6089e381ec1002000083e4f00fae0424")
        code += b"\xe8\0\0\0\0"  # call $+5 (PIC delta)
        pc = rva + len(code)
        code += b"\x58\xff\x90" + struct.pack("<i", iat - pc)  # pop eax; call [eax + disp32]
        code += b"\x3d" + struct.pack("<I", magic)  # cmp eax, magic
        branch = len(code)
        code += b"\x75\0"  # jne failure
        code += bytes.fromhex("0fae0c2489dc619d")  # fxrstor [esp]; mov esp, ebx; popad; popfd
        code += b"\xe9" + struct.pack("<i", original - (rva + len(code) + 5))  # jmp original_oep
        failure = len(code)
        code += bytes.fromhex("0f0b")  # ud2 (fail-closed)
        code[branch + 1] = failure - (branch + 2)

        if start + len(code) > section.SizeOfRawData:
            raise ValueError("insufficient section padding for pre-entry bootstrap stub")

        result = bytearray(patched)
        offset = section.PointerToRawData + start
        result[offset : offset + len(code)] = code
        struct.pack_into(
            "<I", result, section.get_field_absolute_offset("Misc_VirtualSize"), start + len(code)
        )
        struct.pack_into(
            "<I", result, section.get_field_absolute_offset("Characteristics"), 0xE0000060
        )
        struct.pack_into(
            "<I",
            result,
            pe.OPTIONAL_HEADER.get_field_absolute_offset("AddressOfEntryPoint"),
            rva,
        )
        struct.pack_into(
            "<I",
            result,
            pe.OPTIONAL_HEADER.get_field_absolute_offset("SizeOfImage"),
            align(section.VirtualAddress + start + len(code), pe.OPTIONAL_HEADER.SectionAlignment),
        )
        report.update(
            output_sha256=hashlib.sha256(result).hexdigest(),
            entrypoint_unchanged=False,
            original_entrypoint_rva=hex(original),
            bootstrap_entrypoint_rva=hex(rva),
            bootstrap_iat_rva=hex(iat),
            bootstrap_magic=hex(magic),
        )
        return bytes(result), report
    finally:
        pe.close()
