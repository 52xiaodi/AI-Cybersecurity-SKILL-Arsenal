"""
VMProtect Runtime Unpacker v3 — Advanced tools adapted from standalone vmp_dumper.py.

Adds production-grade tools missing in the original MCP module:
  - vmp_analyze_protection_full : Full PE analysis (sections + EP + IAT/TLS dirs + VMP markers)
  - vmp_dump_pe_writefile       : High-speed dump using WriteFile in target process (handles huge modules)
  - vmp_fix_pe_headers_v3       : Fix headers + rename .vmp sections + fix EP
  - vmp_deep_clean_vmp          : Zero ALL DataDirectories (except export/resource), disable ASLR, fix chars
  - vmp_fix_pdata_entropy       : Detect Shannon entropy in .pdata and zero it if VMP-encrypted
  - vmp_verify_strings          : Count visible strings in .rdata after dump (UE marker hunt)
  - vmp_scan_iat_real           : Chunked .rdata scan + DebugSymbol resolution (matches standalone)
  - vmp_save_iat_csv            : Persist resolved IAT to CSV grouped by DLL
  - vmp_rebuild_iat_v3          : Full Import Directory rebuild with hint+names (matches standalone)
  - vmp_clean_existing_dump     : Offline cleanup of an existing dump (no Frida session needed)
  - vmp_dump_full_pipeline_v3   : Standalone-equivalent all-in-one pipeline

All tools are derived line-by-line from vmp_dumper.py to preserve identical behavior.
"""

import os
import struct
import math
import base64
import threading
from typing import Any, Dict, List, Optional

from pydantic import Field

from ..server import (
    mcp,
    _scripts,
    _script_messages,
    _message_locks,
    global_persistent_scripts,
    _run_script,
)


# ---------------------------------------------------------------------------
# Internal helpers (PE parsing on disk)
# ---------------------------------------------------------------------------

def _read_pe_layout(path: str) -> Dict[str, Any]:
    """Parse a PE file on disk and return its core layout (sections, EP, magic)."""
    with open(path, "rb") as f:
        raw = f.read()
    if len(raw) < 0x40 or raw[0:2] != b"MZ":
        raise ValueError("Not a valid PE: missing MZ")
    e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
    if raw[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        raise ValueError("Not a valid PE: missing PE signature")
    num_sections = struct.unpack_from("<H", raw, e_lfanew + 6)[0]
    opt_header_size = struct.unpack_from("<H", raw, e_lfanew + 20)[0]
    section_table = e_lfanew + 24 + opt_header_size
    magic = struct.unpack_from("<H", raw, e_lfanew + 24)[0]
    is_pe64 = magic == 0x20b
    sections: List[Dict[str, Any]] = []
    for i in range(num_sections):
        sh = section_table + i * 40
        name = raw[sh:sh + 8].rstrip(b"\x00").decode("utf-8", errors="replace")
        vsize = struct.unpack_from("<I", raw, sh + 8)[0]
        va = struct.unpack_from("<I", raw, sh + 12)[0]
        raw_size = struct.unpack_from("<I", raw, sh + 16)[0]
        raw_ptr = struct.unpack_from("<I", raw, sh + 20)[0]
        chars = struct.unpack_from("<I", raw, sh + 36)[0]
        sections.append({
            "name": name, "va": va, "vsize": vsize,
            "raw_size": raw_size, "raw_ptr": raw_ptr, "chars": chars,
            "hdr_off": sh,
        })
    return {
        "e_lfanew": e_lfanew,
        "num_sections": num_sections,
        "opt_header_size": opt_header_size,
        "section_table": section_table,
        "is_pe64": is_pe64,
        "magic": magic,
        "sections": sections,
    }


# ---------------------------------------------------------------------------
# Tool: Full protection analysis (sections + EP + IAT/TLS directories)
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_analyze_protection_full(
    session_id: str = Field(description="Session ID from create_interactive_session."),
) -> Dict[str, Any]:
    """Full VMProtect protection analysis of the main module in the attached process.

    Reads PE headers live from memory and returns:
      - Module name / base / size / arch
      - Entry Point + section that contains it (detects virtualized EP)
      - All sections with VA, VSize, RawSize, Characteristics
      - VMP markers (.vmp* sections + VMProtectSDK DLL loaded)
      - Import Directory / IAT Directory / TLS Directory RVAs (detects destroyed dir)

    Mirrors the standalone `VMPDumper.analyze_protection()` behavior 1:1.
    """
    code = """
    (function() {
        var main = Process.enumerateModules()[0];
        var base = main.base;
        var e_lfanew = base.add(0x3C).readU32();
        var peHeader = base.add(e_lfanew);
        var numSections = peHeader.add(6).readU16();
        var optHeaderSize = peHeader.add(20).readU16();
        var optHeader = peHeader.add(24);
        var magic = optHeader.readU16();
        var ep = optHeader.add(16).readU32();
        var sectionStart = peHeader.add(24 + optHeaderSize);
        var sections = [];
        var hasVMP = false;
        var epSection = '';
        for (var i = 0; i < numSections; i++) {
            var sh = sectionStart.add(i * 40);
            var nameBytes = new Uint8Array(sh.readByteArray(8));
            var name = '';
            for (var j = 0; j < 8; j++) {
                if (nameBytes[j] === 0) break;
                name += String.fromCharCode(nameBytes[j]);
            }
            var vsize   = sh.add(8).readU32();
            var va      = sh.add(12).readU32();
            var rawSize = sh.add(16).readU32();
            var chars   = sh.add(36).readU32();
            if (name.indexOf('.vmp') !== -1) hasVMP = true;
            if (ep >= va && ep < va + vsize) epSection = name;
            sections.push({ name: name, va: va, vsize: vsize, rawSize: rawSize, chars: chars });
        }
        var vmpSDK = false;
        try { vmpSDK = Module.findBaseAddress('VMProtectSDK64.dll') !== null; } catch(e) {}
        try { if (!vmpSDK) vmpSDK = Module.findBaseAddress('VMProtectSDK32.dll') !== null; } catch(e) {}
        var importRVA = 0, importSize = 0, iatRVA = 0, iatSize = 0, tlsRVA = 0, tlsSize = 0;
        if (magic === 0x20b) {
            importRVA  = optHeader.add(112 + 1*8).readU32();
            importSize = optHeader.add(112 + 1*8 + 4).readU32();
            iatRVA     = optHeader.add(112 + 12*8).readU32();
            iatSize    = optHeader.add(112 + 12*8 + 4).readU32();
            tlsRVA     = optHeader.add(112 + 9*8).readU32();
            tlsSize    = optHeader.add(112 + 9*8 + 4).readU32();
        }
        send({
            success: true,
            name: main.name,
            base: main.base.toString(),
            size: main.size,
            pe64: magic === 0x20b,
            ep: ep,
            epSection: epSection,
            sections: sections,
            hasVMP: hasVMP,
            vmpSDK: vmpSDK,
            importRVA: importRVA, importSize: importSize,
            iatRVA: iatRVA, iatSize: iatSize,
            tlsRVA: tlsRVA, tlsSize: tlsSize,
            numModules: Process.enumerateModules().length
        });
    })();
    """
    r = _run_script(session_id, code, timeout=10.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p.get("description", "Frida error")}
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown error")}

    warnings: List[str] = []
    if p["hasVMP"]:
        warnings.append("VMProtect DETECTED (.vmp sections found)")
    if p["vmpSDK"]:
        warnings.append("VMProtectSDK DLL loaded in process")
    if p["epSection"].startswith(".vmp"):
        warnings.append("Entry Point VIRTUALIZED (inside .vmp section)")
    if p["importRVA"] == 0:
        warnings.append("Import Directory DESTROYED by VMProtect")

    return {
        "status": "success",
        "module": {
            "name": p["name"],
            "base": p["base"],
            "size_bytes": p["size"],
            "size_mb": round(p["size"] / 1048576, 2),
            "pe64": p["pe64"],
        },
        "entry_point": {"rva": p["ep"], "section": p["epSection"]},
        "sections": p["sections"],
        "directories": {
            "import": {"rva": p["importRVA"], "size": p["importSize"]},
            "iat":    {"rva": p["iatRVA"],    "size": p["iatSize"]},
            "tls":    {"rva": p["tlsRVA"],    "size": p["tlsSize"]},
        },
        "vmp_markers": {"has_vmp_sections": p["hasVMP"], "vmp_sdk_loaded": p["vmpSDK"]},
        "loaded_modules": p["numModules"],
        "warnings": warnings,
    }


# ---------------------------------------------------------------------------
# Tool: High-speed PE dump using WriteFile in target process
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_dump_pe_writefile(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    output_path: str = Field(description="Absolute path where the dumped .exe will be written."),
    sections: Optional[List[Dict[str, Any]]] = Field(
        default=None,
        description="Optional sections list from vmp_analyze_protection_full. If None, analyzes first.",
    ),
    timeout_seconds: int = Field(
        default=180,
        description="Max seconds to wait for the dump to finish (default 180).",
    ),
) -> Dict[str, Any]:
    """High-speed dump using CreateFile/WriteFile inside the target process.

    Mirrors the standalone `dump_process` behavior:
      - Writes PE headers (first 0x1000 bytes)
      - Iterates each section, reads VA range in 1 MB chunks, writes to disk
      - Tolerates unreadable pages (fills with zeros, reports errors per section)

    This is dramatically faster than base64-streaming for multi-GB modules
    because writes happen entirely inside the target process via Windows API.
    Requires the target process to have write access to the output path.

    Returns per-section bytes written + total errors.
    """
    if session_id not in _scripts:
        return {"status": "error", "error": f"Session '{session_id}' not found"}

    # 1) Get sections if caller did not provide them
    if sections is None:
        a = vmp_analyze_protection_full(session_id=session_id)
        if a.get("status") != "success":
            return {"status": "error", "step": "analyze", "error": a.get("error")}
        sections = a["sections"]

    if not sections:
        return {"status": "error", "error": "No sections to dump"}

    # 2) Build JS section list literal
    section_defs = ",".join(
        f"{{n:'{s['name']}',va:0x{s['va']:x},sz:0x{s['vsize']:x}}}"
        for s in sections
    )
    escaped_path = output_path.replace("\\", "\\\\")

    js_dump = f"""
    (function() {{
        var k32 = Process.getModuleByName('kernel32.dll');
        var CreateFileA    = new NativeFunction(k32.getExportByName('CreateFileA'),    'pointer', ['pointer','uint','uint','pointer','uint','uint','pointer']);
        var WriteFile      = new NativeFunction(k32.getExportByName('WriteFile'),      'bool',    ['pointer','pointer','uint','pointer','pointer']);
        var SetFilePointer = new NativeFunction(k32.getExportByName('SetFilePointer'), 'uint',    ['pointer','int','pointer','uint']);
        var CloseHandleFn  = new NativeFunction(k32.getExportByName('CloseHandle'),    'bool',    ['pointer']);
        var DeleteFileA    = new NativeFunction(k32.getExportByName('DeleteFileA'),    'bool',    ['pointer']);
        var base = Process.enumerateModules()[0].base;
        var bw = Memory.alloc(4);
        var outPath = Memory.allocUtf8String('{escaped_path}');
        DeleteFileA(outPath);
        var hFile = CreateFileA(outPath, 0x40000000, 0, ptr(0), 2, 0x80, ptr(0));
        if (hFile.toInt32() === -1) {{
            send({{ success: false, error: 'Cannot create output file (access denied?)' }});
            return;
        }}
        SetFilePointer(hFile, 0, ptr(0), 0);
        WriteFile(hFile, base, 0x1000, bw, ptr(0));
        var headersWritten = bw.readU32();
        var secs = [{section_defs}];
        var results = [];
        var totalErrors = 0;
        var chunk = 1024 * 1024;
        for (var s = 0; s < secs.length; s++) {{
            SetFilePointer(hFile, secs[s].va, ptr(0), 0);
            var w = 0, e = 0;
            for (var o = 0; o < secs[s].sz; o += chunk) {{
                var sz = Math.min(chunk, secs[s].sz - o);
                try {{
                    WriteFile(hFile, base.add(secs[s].va + o), sz, bw, ptr(0));
                    w += bw.readU32();
                }} catch (ex) {{
                    var z = Memory.alloc(sz);
                    WriteFile(hFile, z, sz, bw, ptr(0));
                    w += sz; e++;
                }}
            }}
            totalErrors += e;
            results.push({{ section: secs[s].n, written: w, errors: e }});
        }}
        CloseHandleFn(hFile);
        send({{
            success: true,
            headers_written: headersWritten,
            sections: results,
            total_errors: totalErrors,
            output_path: '{escaped_path}'
        }});
    }})();
    """
    r = _run_script(session_id, js_dump, timeout=float(timeout_seconds))
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from dump script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p.get("description", "Frida error")}
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown error")}

    file_size = 0
    if os.path.exists(output_path):
        file_size = os.path.getsize(output_path)

    return {
        "status": "success",
        "output_path": output_path,
        "headers_written": p["headers_written"],
        "sections": p["sections"],
        "total_errors": p["total_errors"],
        "file_size_bytes": file_size,
        "file_size_mb": round(file_size / 1048576, 2),
        "next_step": "Run vmp_fix_pe_headers_v3 + vmp_deep_clean_vmp + vmp_fix_pdata_entropy",
    }


# ---------------------------------------------------------------------------
# Tool: Fix PE headers (rename .vmp sections + EP to .text)
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_fix_pe_headers_v3(
    dump_path: str = Field(description="Path to the dumped PE file."),
) -> Dict[str, Any]:
    """Fix PE section headers after a memory dump (standalone _fix_pe_headers).

    For every section:
      - PointerToRawData = VirtualAddress
      - SizeOfRawData    = VirtualSize
      - If the name starts with `.vmp`, rename to `.secN` and set characteristics
        to CODE|READ|EXECUTE (0x60000020)

    Also redirects the PE Entry Point to the `.text` section start if found.
    Returns the rename map and the new entry point.
    """
    if not os.path.exists(dump_path):
        return {"status": "error", "error": f"File not found: {dump_path}"}

    renamed: List[Dict[str, Any]] = []
    text_va: Optional[int] = None

    try:
        with open(dump_path, "r+b") as f:
            f.seek(0x3C)
            e_lfanew = struct.unpack("<I", f.read(4))[0]
            f.seek(e_lfanew + 6)
            num_sections = struct.unpack("<H", f.read(2))[0]
            f.seek(e_lfanew + 20)
            opt_header_size = struct.unpack("<H", f.read(2))[0]
            section_table = e_lfanew + 24 + opt_header_size
            f.seek(e_lfanew + 24)
            magic = struct.unpack("<H", f.read(2))[0]
            is_pe64 = magic == 0x20b

            for i in range(num_sections):
                sh = section_table + i * 40
                f.seek(sh)
                name = f.read(8).rstrip(b"\x00").decode("utf-8", errors="replace")
                f.seek(sh + 8)
                vsize = struct.unpack("<I", f.read(4))[0]
                va = struct.unpack("<I", f.read(4))[0]

                # RawSize = VSize, RawPtr = VA
                f.seek(sh + 16); f.write(struct.pack("<I", vsize))
                f.seek(sh + 20); f.write(struct.pack("<I", va))

                if name == ".text":
                    text_va = va

                if name.startswith(".vmp"):
                    new_name_bytes = f".sec{i}".encode("utf-8").ljust(8, b"\x00")
                    f.seek(sh); f.write(new_name_bytes)
                    f.seek(sh + 36); f.write(struct.pack("<I", 0x60000020))
                    renamed.append({"index": i, "old": name, "new": f".sec{i}"})

            new_ep: Optional[int] = None
            if text_va is not None:
                f.seek(e_lfanew + 24 + 16)
                f.write(struct.pack("<I", text_va))
                new_ep = text_va

        return {
            "status": "success",
            "dump_path": dump_path,
            "is_pe64": is_pe64,
            "num_sections": num_sections,
            "renamed_vmp_sections": renamed,
            "entry_point_redirected": new_ep is not None,
            "new_entry_point": (hex(new_ep) if new_ep is not None else None),
        }
    except Exception as e:
        return {"status": "error", "error": f"Fix PE headers failed: {e}"}


# ---------------------------------------------------------------------------
# Tool: Deep clean VMProtect traces
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_deep_clean_vmp(
    dump_path: str = Field(description="Path to the dumped PE file."),
) -> Dict[str, Any]:
    """Deep cleanup of every VMProtect trace left in a dump (standalone _deep_clean_vmp).

    Operations:
      - For PE64: zero ALL DataDirectories EXCEPT [0]=Export and [2]=Resource
      - For PE64: disable ASLR (clear IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE = 0x0040)
      - Force standard Characteristics on well-known sections (.text/.rdata/.data/.pdata/.rsrc/.reloc/.fptable/_RDATA)

    Returns the list of cleared directories and characteristics changes.
    """
    if not os.path.exists(dump_path):
        return {"status": "error", "error": f"File not found: {dump_path}"}

    cleared_dirs: List[Dict[str, Any]] = []
    chars_changes: List[Dict[str, Any]] = []
    aslr_change: Optional[Dict[str, Any]] = None

    try:
        with open(dump_path, "r+b") as f:
            f.seek(0x3C)
            e_lfanew = struct.unpack("<I", f.read(4))[0]
            f.seek(e_lfanew + 6)
            num_sections = struct.unpack("<H", f.read(2))[0]
            f.seek(e_lfanew + 20)
            opt_header_size = struct.unpack("<H", f.read(2))[0]
            section_table = e_lfanew + 24 + opt_header_size
            f.seek(e_lfanew + 24)
            magic = struct.unpack("<H", f.read(2))[0]
            is_pe64 = magic == 0x20b

            if is_pe64:
                for idx in range(16):
                    if idx in (0, 2):  # keep Export + Resource
                        continue
                    dd_off = e_lfanew + 24 + 112 + idx * 8
                    f.seek(dd_off)
                    rva, size = struct.unpack("<II", f.read(8))
                    if rva != 0:
                        f.seek(dd_off)
                        f.write(struct.pack("<II", 0, 0))
                        cleared_dirs.append({"index": idx, "old_rva": hex(rva), "old_size": size})

                dll_chars_off = e_lfanew + 24 + 70
                f.seek(dll_chars_off)
                dll_chars = struct.unpack("<H", f.read(2))[0]
                new_dll_chars = dll_chars & ~0x0040
                if new_dll_chars != dll_chars:
                    f.seek(dll_chars_off)
                    f.write(struct.pack("<H", new_dll_chars))
                    aslr_change = {"old": hex(dll_chars), "new": hex(new_dll_chars)}

            standard_chars = {
                ".text":    0x60000020,
                ".rdata":   0x40000040,
                ".data":    0xC0000040,
                ".pdata":   0x40000040,
                "_RDATA":   0x40000040,
                ".rsrc":    0x40000040,
                ".reloc":   0x42000040,
                ".fptable": 0x40000040,
            }
            for i in range(num_sections):
                sh = section_table + i * 40
                f.seek(sh)
                name = f.read(8).rstrip(b"\x00").decode("utf-8", errors="replace")
                f.seek(sh + 36)
                old_chars = struct.unpack("<I", f.read(4))[0]
                new_chars = standard_chars.get(name)
                if new_chars and old_chars != new_chars:
                    f.seek(sh + 36)
                    f.write(struct.pack("<I", new_chars))
                    chars_changes.append({
                        "section": name, "old": hex(old_chars), "new": hex(new_chars)
                    })

        return {
            "status": "success",
            "dump_path": dump_path,
            "is_pe64": is_pe64,
            "data_directories_cleared": cleared_dirs,
            "aslr_change": aslr_change,
            "characteristics_changes": chars_changes,
        }
    except Exception as e:
        return {"status": "error", "error": f"Deep clean failed: {e}"}


# ---------------------------------------------------------------------------
# Tool: Fix .pdata entropy
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_fix_pdata_entropy(
    dump_path: str = Field(description="Path to the dumped PE file."),
    sections: Optional[List[Dict[str, Any]]] = Field(
        default=None,
        description="Optional sections list. If None, parsed from the dump itself.",
    ),
    entropy_threshold: float = Field(
        default=7.0,
        description="Shannon entropy threshold (bits/byte) above which .pdata is considered encrypted.",
    ),
) -> Dict[str, Any]:
    """Detect Shannon entropy of `.pdata` and zero it if encrypted by VMProtect.

    Mirrors standalone `_fix_pdata_entropy`:
      1. Read up to 512 KB of `.pdata` and compute Shannon entropy
      2. If entropy >= threshold:
         - Fill the entire `.pdata` section with zeros (in-VA space)
         - Zero DataDirectory[3] (Exception Directory) so the loader skips it
         - Force `.pdata` characteristics to 0x40000040 (INIT_DATA|READ)

    Returns the measured entropy and whether the section was cleaned.
    """
    if not os.path.exists(dump_path):
        return {"status": "error", "error": f"File not found: {dump_path}"}

    # Resolve sections from disk if not provided
    if sections is None:
        try:
            layout = _read_pe_layout(dump_path)
            sections = layout["sections"]
        except Exception as e:
            return {"status": "error", "error": f"Cannot parse PE: {e}"}

    pdata = next((s for s in sections if s.get("name") == ".pdata"), None)
    if not pdata:
        return {"status": "skipped", "reason": "No .pdata section in this PE"}

    pdata_va = pdata["va"]
    pdata_vsize = pdata["vsize"]

    try:
        with open(dump_path, "r+b") as f:
            f.seek(pdata_va)
            sample_size = min(pdata_vsize, 0x80000)
            data = f.read(sample_size)
            if len(data) == 0:
                return {"status": "skipped", "reason": ".pdata is empty"}

            freq = [0] * 256
            for b in data:
                freq[b] += 1
            entropy = 0.0
            n = len(data)
            for c in freq:
                if c > 0:
                    p = c / n
                    entropy -= p * math.log2(p)

            if entropy < entropy_threshold:
                return {
                    "status": "success",
                    "dump_path": dump_path,
                    "entropy_bits_per_byte": round(entropy, 3),
                    "threshold": entropy_threshold,
                    "cleaned": False,
                    "reason": "Entropy below threshold — no cleanup needed",
                }

            # Zero the section
            f.seek(pdata_va)
            zero_block = b"\x00" * min(0x10000, pdata_vsize)
            written = 0
            while written < pdata_vsize:
                to_write = min(len(zero_block), pdata_vsize - written)
                f.write(zero_block[:to_write])
                written += to_write

            # Zero DataDirectory[3] (Exception)
            f.seek(0x3C)
            e_lfanew = struct.unpack("<I", f.read(4))[0]
            f.seek(e_lfanew + 24)
            magic = struct.unpack("<H", f.read(2))[0]
            is64 = magic == 0x20b
            exc_dd_off = e_lfanew + 24 + (112 if is64 else 96) + 3 * 8
            f.seek(exc_dd_off)
            old_rva, old_sz = struct.unpack("<II", f.read(8))
            f.seek(exc_dd_off)
            f.write(struct.pack("<II", 0, 0))

            # Force .pdata characteristics to READ|INIT_DATA
            f.seek(e_lfanew + 6)
            num_sec = struct.unpack("<H", f.read(2))[0]
            f.seek(e_lfanew + 20)
            opt_sz = struct.unpack("<H", f.read(2))[0]
            sec_table = e_lfanew + 24 + opt_sz
            old_chars = None
            new_chars = 0x40000040
            for i in range(num_sec):
                sh = sec_table + i * 40
                f.seek(sh)
                sname = f.read(8).rstrip(b"\x00").decode("utf-8", errors="replace")
                if sname == ".pdata":
                    f.seek(sh + 36)
                    old_chars = struct.unpack("<I", f.read(4))[0]
                    f.seek(sh + 36)
                    f.write(struct.pack("<I", new_chars))
                    break

        return {
            "status": "success",
            "dump_path": dump_path,
            "entropy_bits_per_byte": round(entropy, 3),
            "threshold": entropy_threshold,
            "cleaned": True,
            "bytes_zeroed": pdata_vsize,
            "exception_directory_was": {"rva": hex(old_rva), "size": old_sz},
            "pdata_characteristics": {
                "old": (hex(old_chars) if old_chars is not None else None),
                "new": hex(new_chars),
            },
        }
    except Exception as e:
        return {"status": "error", "error": f"Fix pdata entropy failed: {e}"}


# ---------------------------------------------------------------------------
# Tool: Verify printable strings in .rdata
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_verify_strings(
    dump_path: str = Field(description="Path to the dumped PE file."),
    min_length: int = Field(default=6, description="Minimum printable string length to count."),
    max_scan_bytes: int = Field(
        default=0x500000,
        description="Maximum bytes of .rdata to scan (default 5 MB to keep it fast).",
    ),
) -> Dict[str, Any]:
    """Scan `.rdata` for ASCII printable strings and report well-known engine markers.

    Mirrors standalone `_verify_strings`:
      - Counts strings of length >= min_length
      - Reports which of these markers appear: Engine, World, Player, Camera, Actor,
        Object, Character, Weapon, Health, Damage
    Useful as a sanity check after a dump (zero strings -> dump is corrupted).
    """
    if not os.path.exists(dump_path):
        return {"status": "error", "error": f"File not found: {dump_path}"}

    try:
        layout = _read_pe_layout(dump_path)
    except Exception as e:
        return {"status": "error", "error": f"Cannot parse PE: {e}"}

    rdata = next((s for s in layout["sections"] if s["name"] == ".rdata"), None)
    if not rdata:
        return {"status": "skipped", "reason": "No .rdata section"}

    try:
        with open(dump_path, "rb") as f:
            f.seek(rdata["va"])
            data = f.read(min(rdata["vsize"], max_scan_bytes))
    except Exception as e:
        return {"status": "error", "error": f"Read .rdata failed: {e}"}

    count = 0
    i = 0
    n = len(data)
    while i < n:
        if 32 <= data[i] < 127:
            j = i
            while j < n and 32 <= data[j] < 127:
                j += 1
            if j - i >= min_length:
                count += 1
            i = j
        else:
            i += 1

    markers = [b"Engine", b"World", b"Player", b"Camera", b"Actor",
               b"Object", b"Character", b"Weapon", b"Health", b"Damage"]
    found = [m.decode() for m in markers if m in data]

    return {
        "status": "success",
        "dump_path": dump_path,
        "rdata_va": hex(rdata["va"]),
        "rdata_vsize": rdata["vsize"],
        "scanned_bytes": len(data),
        "strings_count": count,
        "min_length": min_length,
        "markers_found": found,
        "looks_corrupted": count == 0,
    }


# ---------------------------------------------------------------------------
# Tool: Real IAT scan via chunked .rdata + DebugSymbol
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_scan_iat_real(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    chunk_size: int = Field(default=2 * 1024 * 1024, description="Chunk size to read from .rdata (default 2 MB)."),
    resolve_batch: int = Field(default=200, description="DebugSymbol resolution batch size (default 200)."),
    chunk_timeout: float = Field(default=30.0, description="Per-chunk read timeout (seconds)."),
    resolve_timeout: float = Field(default=20.0, description="Per-batch resolve timeout (seconds)."),
) -> Dict[str, Any]:
    """Scan `.rdata` chunk-by-chunk to discover real IAT pointers, then resolve names.

    Pipeline (mirrors standalone `scan_iat_from_memory`):
      1. Enumerate modules to get main module range + external module ranges
      2. Read `.rdata` in chunks (default 2 MB) and parse every 8-byte qword
      3. Keep pointers that fall inside any external module range
      4. Resolve each pointer to (module, function) via DebugSymbol.fromAddress
         (falls back to enumerating exports)

    Returns a dict: { rva_hex -> {module, funcptr, name} } plus per-DLL summary.
    Only works for 64-bit targets currently (pointer size = 8).
    """
    if session_id not in _scripts:
        return {"status": "error", "error": f"Session '{session_id}' not found"}

    # 1) Need protection info first
    a = vmp_analyze_protection_full(session_id=session_id)
    if a.get("status") != "success":
        return {"status": "error", "step": "analyze", "error": a.get("error")}
    if not a["module"]["pe64"]:
        return {"status": "error", "error": "vmp_scan_iat_real currently supports PE64 only"}

    rdata = next((s for s in a["sections"] if s["name"] == ".rdata"), None)
    if not rdata:
        return {"status": "error", "error": ".rdata not found in main module"}

    rdata_va = rdata["va"]
    rdata_size = rdata["vsize"]

    # 2) Enumerate modules + ranges
    mod_js = """
    (function() {
        var mods = Process.enumerateModules();
        var main = mods[0];
        var ext = [];
        for (var i = 1; i < mods.length; i++) {
            ext.push({ name: mods[i].name, base: mods[i].base.toString(), size: mods[i].size });
        }
        send({ success: true, mainBase: main.base.toString(), mainSize: main.size, ext: ext });
    })();
    """
    r = _run_script(session_id, mod_js, timeout=10.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "Failed to enumerate modules (timed out)"}
    minfo = r["payloads"][0]
    if not minfo.get("success"):
        return {"status": "error", "error": minfo.get("error", "Module enum failed")}

    main_base = int(minfo["mainBase"], 16)
    main_end = main_base + minfo["mainSize"]
    ext_ranges = [
        {"name": m["name"], "base": int(m["base"], 16),
         "end": int(m["base"], 16) + m["size"]}
        for m in minfo["ext"]
    ]

    # 3) Iterate .rdata in chunks
    session = _scripts[session_id]
    iat_entries: Dict[int, Dict[str, Any]] = {}  # rva -> {module, funcptr}
    chunks_failed = 0
    total_chunks = (rdata_size + chunk_size - 1) // chunk_size

    for idx, offset in enumerate(range(0, rdata_size, chunk_size)):
        sz = min(chunk_size, rdata_size - offset)
        va_offset = rdata_va + offset

        js = f"""
        (function() {{
            try {{
                var main = Process.enumerateModules()[0];
                var data = main.base.add({va_offset}).readByteArray({sz});
                send('chunk_ok', data);
            }} catch (e) {{
                send({{ __chunk_error__: true, error: e.toString() }});
            }}
        }})();
        """
        chunk_holder = [None]
        chunk_done = threading.Event()

        def on_msg(message, data):
            if message["type"] == "send":
                payload = message["payload"]
                if isinstance(payload, dict) and payload.get("__chunk_error__"):
                    chunk_holder[0] = None
                else:
                    chunk_holder[0] = data
                chunk_done.set()
            elif message["type"] == "error":
                chunk_done.set()

        script = session.create_script(js)
        script.on("message", on_msg)
        script.load()
        chunk_done.wait(timeout=chunk_timeout)
        try:
            script.unload()
        except Exception:
            pass

        if chunk_holder[0] is None:
            chunks_failed += 1
            continue

        chunk_data = chunk_holder[0]
        num_ptrs = len(chunk_data) // 8
        for i in range(num_ptrs):
            ptr_val = struct.unpack_from("<Q", chunk_data, i * 8)[0]
            if ptr_val == 0:
                continue
            if main_base <= ptr_val < main_end:
                continue
            for em in ext_ranges:
                if em["base"] <= ptr_val < em["end"]:
                    rva = va_offset + i * 8
                    iat_entries[rva] = {"module": em["name"], "funcptr": ptr_val}
                    break

    # 4) Resolve names in batches
    resolved: Dict[str, Dict[str, Any]] = {}
    by_ptr: Dict[int, Dict[str, Any]] = {}
    for rva, info in iat_entries.items():
        by_ptr[info["funcptr"]] = {"rva": rva, "module": info["module"]}

    ptrs_list = list(by_ptr.keys())
    for batch_start in range(0, len(ptrs_list), resolve_batch):
        batch = ptrs_list[batch_start:batch_start + resolve_batch]
        ptrs_js = ",".join(f'ptr("0x{p:x}")' for p in batch)
        js3 = f"""
        (function() {{
            var ptrs = [{ptrs_js}];
            var out = {{}};
            for (var i = 0; i < ptrs.length; i++) {{
                var sym = null;
                try {{ sym = DebugSymbol.fromAddress(ptrs[i]); }} catch (e) {{}}
                var name = '';
                if (sym && sym.name && sym.name.length > 0) name = sym.name;
                else {{
                    try {{
                        var exp = Process.enumerateModules().map(function(m) {{
                            var e2 = m.enumerateExports().filter(function(ex) {{
                                return ex.address.equals(ptrs[i]);
                            }});
                            return e2.length > 0 ? e2[0].name : null;
                        }}).filter(function(x) {{ return x !== null; }});
                        if (exp.length > 0) name = exp[0];
                    }} catch (e2) {{}}
                }}
                out[ptrs[i].toString()] = name;
            }}
            send(out);
        }})();
        """
        r3 = _run_script(session_id, js3, timeout=resolve_timeout)
        if r3["timed_out"] or not r3["payloads"]:
            continue
        payload = r3["payloads"][0]
        if not isinstance(payload, dict):
            continue
        for ptr_str, fname in payload.items():
            try:
                ptr_int = int(ptr_str, 16)
            except Exception:
                continue
            if ptr_int in by_ptr:
                meta = by_ptr[ptr_int]
                resolved[hex(meta["rva"])] = {
                    "module": meta["module"],
                    "funcptr": hex(ptr_int),
                    "name": fname or "",
                }

    # Add entries with no resolved name
    for rva, info in iat_entries.items():
        key = hex(rva)
        if key not in resolved:
            resolved[key] = {
                "module": info["module"],
                "funcptr": hex(info["funcptr"]),
                "name": "",
            }

    # Per-DLL summary
    by_dll: Dict[str, int] = {}
    named_count = 0
    for v in resolved.values():
        by_dll[v["module"]] = by_dll.get(v["module"], 0) + 1
        if v["name"]:
            named_count += 1

    return {
        "status": "success",
        "total_entries": len(resolved),
        "named_entries": named_count,
        "chunks_processed": total_chunks,
        "chunks_failed": chunks_failed,
        "external_modules": len(ext_ranges),
        "by_dll_top": sorted(by_dll.items(), key=lambda x: -x[1])[:20],
        "iat": resolved,
    }


# ---------------------------------------------------------------------------
# Tool: Save IAT to CSV
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_save_iat_csv(
    iat: Dict[str, Dict[str, Any]] = Field(
        description="IAT dict returned by vmp_scan_iat_real (rva_hex -> {module, funcptr, name})."
    ),
    output_csv: str = Field(description="Path to the CSV file to write."),
) -> Dict[str, Any]:
    """Persist a resolved IAT to a CSV file, grouped by DLL with per-DLL counts.

    Mirrors standalone `save_iat_csv`. CSV columns: rva,module,funcptr,name.
    Returns counts per module (top 15) and total rows written.
    """
    try:
        by_mod: Dict[str, List[tuple]] = {}
        for rva_str, info in iat.items():
            mod = info.get("module", "?")
            by_mod.setdefault(mod, []).append((rva_str, info))

        out_dir = os.path.dirname(output_csv)
        if out_dir and not os.path.exists(out_dir):
            os.makedirs(out_dir, exist_ok=True)

        rows_written = 0
        with open(output_csv, "w", encoding="utf-8", newline="") as f:
            f.write("rva,module,funcptr,name\n")
            for mod in sorted(by_mod.keys(), key=lambda x: -len(by_mod[x])):
                # Sort by numeric rva
                entries = sorted(by_mod[mod], key=lambda e: int(e[0], 16))
                for rva_str, info in entries:
                    f.write(f"{rva_str},{info.get('module','')},{info.get('funcptr','')},{info.get('name','')}\n")
                    rows_written += 1

        top = sorted(by_mod.items(), key=lambda x: -len(x[1]))[:15]
        return {
            "status": "success",
            "output_csv": output_csv,
            "rows_written": rows_written,
            "dll_count": len(by_mod),
            "top_dlls": [{"module": m, "imports": len(v)} for m, v in top],
        }
    except Exception as e:
        return {"status": "error", "error": f"Save IAT CSV failed: {e}"}


# ---------------------------------------------------------------------------
# Tool: Rebuild Import Directory into the dump
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_rebuild_iat_v3(
    dump_path: str = Field(description="Path to the dumped PE file."),
    iat: Dict[str, Dict[str, Any]] = Field(
        description="IAT dict (rva_hex -> {module, funcptr, name}) from vmp_scan_iat_real."
    ),
    new_section_name: str = Field(default=".idata", description="Name of the new section (max 8 chars)."),
) -> Dict[str, Any]:
    """Append a new `.idata` section to the dump containing a full Import Directory.

    Mirrors the standalone `rebuild_iat_in_dump` byte-for-byte:
      - Groups IAT entries by DLL
      - Lays out: [IMAGE_IMPORT_DESCRIPTOR*N+null] [DLL names] [hint+name entries]
        [ILT thunks per DLL+null] [IAT thunks per DLL+null]
      - Appends raw bytes to the file aligned to 0x200
      - Adds a section table entry pointing to the new VA
      - Updates SizeOfImage, NumberOfSections, DataDirectory[1] (Import), DataDirectory[12] (IAT)

    Returns the new section info, RVAs, and counts.
    """
    if not os.path.exists(dump_path):
        return {"status": "error", "error": f"File not found: {dump_path}"}
    if not iat:
        return {"status": "error", "error": "Empty IAT — nothing to rebuild"}

    # Normalize input: parse rva/funcptr from hex strings
    by_dll: Dict[str, List[Dict[str, Any]]] = {}
    for rva_str, info in iat.items():
        try:
            rva_int = int(rva_str, 16) if isinstance(rva_str, str) else int(rva_str)
        except Exception:
            continue
        dll = (info.get("module") or "UNKNOWN.DLL").upper()
        by_dll.setdefault(dll, []).append({
            "rva": rva_int,
            "module": info.get("module", "UNKNOWN.DLL"),
            "name": info.get("name") or f"Func_{rva_int:x}",
        })

    if not by_dll:
        return {"status": "error", "error": "No valid IAT entries after normalization"}

    try:
        with open(dump_path, "r+b") as f:
            # Read headers
            f.seek(0x3C)
            e_lfanew = struct.unpack("<I", f.read(4))[0]
            f.seek(e_lfanew + 6)
            num_sections = struct.unpack("<H", f.read(2))[0]
            f.seek(e_lfanew + 20)
            opt_sz = struct.unpack("<H", f.read(2))[0]
            f.seek(e_lfanew + 24)
            magic = struct.unpack("<H", f.read(2))[0]
            is64 = magic == 0x20b
            section_table = e_lfanew + 24 + opt_sz

            # Find last VA to know where to put the new section
            last_va, last_size = 0, 0
            for i in range(num_sections):
                sh = section_table + i * 40
                f.seek(sh + 12); va = struct.unpack("<I", f.read(4))[0]
                f.seek(sh + 8);  vs = struct.unpack("<I", f.read(4))[0]
                if va + vs > last_va + last_size:
                    last_va = va
                    last_size = vs

            align = 0x1000
            new_section_va = (last_va + last_size + align - 1) & ~(align - 1)

            # Build descriptors area
            num_dlls = len(by_dll)
            desc_size = (num_dlls + 1) * 20  # +1 null descriptor terminator

            dll_names_blob = bytearray()
            hint_names_blob = bytearray()
            thunks_blob = bytearray()      # ILT
            iat_thunks_blob = bytearray()  # IAT

            dll_info: List[Dict[str, Any]] = []

            cur_str_off = desc_size
            # 1) DLL names
            for dll_name, funcs in sorted(by_dll.items()):
                dll_name_off = cur_str_off + len(dll_names_blob)
                dll_names_blob += dll_name.encode("ascii", errors="ignore") + b"\x00"
                if len(dll_names_blob) % 2:
                    dll_names_blob += b"\x00"
                dll_info.append({"name": dll_name, "name_off": dll_name_off, "funcs": funcs})

            # 2) Hint+name entries
            hint_base_off = cur_str_off + len(dll_names_blob)
            cur_hn_off = hint_base_off
            hn_entries: List[tuple] = []
            for dinfo in dll_info:
                for fn in dinfo["funcs"]:
                    fname = fn["name"]
                    hn_off = cur_hn_off + len(hint_names_blob)
                    hint_names_blob += struct.pack("<H", 0)  # hint = 0
                    hint_names_blob += fname.encode("ascii", errors="ignore") + b"\x00"
                    if len(fname) % 2 == 0:
                        hint_names_blob += b"\x00"
                    hn_entries.append((fn["rva"], hn_off))

            # 3) ILT base = right after hint+names
            ilt_base_off = cur_hn_off + len(hint_names_blob)

            # Pre-compute total ILT/IAT size to know where IAT lives
            total_ilt_size = 0
            for dinfo in dll_info:
                total_ilt_size += (len(dinfo["funcs"]) + 1) * 8

            iat_base_off = ilt_base_off + total_ilt_size

            ilt_offsets: List[int] = []
            iat_offsets: List[int] = []
            cur_ilt_off = ilt_base_off
            cur_iat_off = iat_base_off
            hn_idx = 0
            for dinfo in dll_info:
                ilt_offsets.append(cur_ilt_off)
                iat_offsets.append(cur_iat_off)
                for _ in dinfo["funcs"]:
                    hn_off = hn_entries[hn_idx][1]
                    hn_idx += 1
                    thunks_blob     += struct.pack("<Q", new_section_va + hn_off)
                    iat_thunks_blob += struct.pack("<Q", new_section_va + hn_off)
                    cur_ilt_off += 8
                    cur_iat_off += 8
                # Null terminators
                thunks_blob     += struct.pack("<Q", 0)
                iat_thunks_blob += struct.pack("<Q", 0)
                cur_ilt_off += 8
                cur_iat_off += 8

            # 4) Descriptors
            descs = bytearray()
            for i, dinfo in enumerate(dll_info):
                ilt_rva  = new_section_va + ilt_offsets[i]
                iat_rva  = new_section_va + iat_offsets[i]
                name_rva = new_section_va + dinfo["name_off"]
                descs += struct.pack("<IIIII",
                    ilt_rva,   # OriginalFirstThunk
                    0,         # TimeDateStamp
                    0,         # ForwarderChain
                    name_rva,  # Name
                    iat_rva    # FirstThunk (IAT)
                )
            descs += b"\x00" * 20  # null descriptor

            idata = descs + dll_names_blob + hint_names_blob + thunks_blob + iat_thunks_blob
            idata_size = len(idata)
            idata_size_aligned = (idata_size + align - 1) & ~(align - 1)
            idata += b"\x00" * (idata_size_aligned - idata_size)

            # 5) Append at end of file aligned to 0x200
            f.seek(0, 2)
            file_size = f.tell()
            file_align = 0x200
            raw_off = (file_size + file_align - 1) & ~(file_align - 1)
            if raw_off > file_size:
                f.seek(file_size)
                f.write(b"\x00" * (raw_off - file_size))
            f.write(idata)

            # 6) New section header
            new_sh_off = section_table + num_sections * 40
            new_entry = bytearray(40)
            sec_name_bytes = new_section_name.encode("ascii", errors="ignore")[:8]
            new_entry[0:len(sec_name_bytes)] = sec_name_bytes
            struct.pack_into("<I", new_entry, 8,  idata_size)         # VirtualSize
            struct.pack_into("<I", new_entry, 12, new_section_va)     # VirtualAddress
            struct.pack_into("<I", new_entry, 16, idata_size_aligned) # SizeOfRawData
            struct.pack_into("<I", new_entry, 20, raw_off)            # PointerToRawData
            struct.pack_into("<I", new_entry, 36, 0xC0000040)         # RW + INIT_DATA
            f.seek(new_sh_off); f.write(bytes(new_entry))

            # 7) NumberOfSections + SizeOfImage
            f.seek(e_lfanew + 6); f.write(struct.pack("<H", num_sections + 1))
            new_image_size = new_section_va + idata_size_aligned
            new_image_size = (new_image_size + align - 1) & ~(align - 1)
            f.seek(e_lfanew + 24 + 56); f.write(struct.pack("<I", new_image_size))

            # 8) Update DataDirectory[1] (Import) and [12] (IAT)
            imp_dd_off = e_lfanew + 24 + (112 if is64 else 96) + 1 * 8
            iat_dd_off = e_lfanew + 24 + (112 if is64 else 96) + 12 * 8
            f.seek(imp_dd_off); f.write(struct.pack("<II", new_section_va, idata_size))
            iat_section_rva = new_section_va + iat_base_off
            iat_total_size  = len(iat_thunks_blob)
            f.seek(iat_dd_off); f.write(struct.pack("<II", iat_section_rva, iat_total_size))

        total_funcs = sum(len(d["funcs"]) for d in dll_info)
        return {
            "status": "success",
            "dump_path": dump_path,
            "new_section": {
                "name": new_section_name,
                "va": hex(new_section_va),
                "size": idata_size,
                "raw_off": hex(raw_off),
            },
            "dlls_rebuilt": num_dlls,
            "imports_total": total_funcs,
            "import_directory": {"rva": hex(new_section_va), "size": idata_size},
            "iat_directory":    {"rva": hex(iat_section_rva), "size": iat_total_size},
            "next_step": "Open in IDA Pro / x64dbg — imports, xrefs and strings should resolve",
        }
    except Exception as e:
        return {"status": "error", "error": f"Rebuild IAT failed: {e}"}


# ---------------------------------------------------------------------------
# Tool: Offline cleanup of an existing dump (no Frida required)
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_clean_existing_dump(
    dump_path: str = Field(description="Path to an existing PE dump on disk."),
) -> Dict[str, Any]:
    """Run the offline cleanup pipeline on an existing dump (no Frida needed).

    Mirrors standalone `clean_existing_dump`:
      1. Parse PE sections from disk
      2. Run vmp_fix_pe_headers_v3
      3. Run vmp_deep_clean_vmp
      4. Run vmp_fix_pdata_entropy
      5. Run vmp_verify_strings (sanity check)

    Useful when you already have a raw dump and just want post-processing.
    Returns the combined result of every stage.
    """
    if not os.path.exists(dump_path):
        return {"status": "error", "error": f"File not found: {dump_path}"}

    try:
        layout = _read_pe_layout(dump_path)
    except Exception as e:
        return {"status": "error", "step": "parse_pe", "error": str(e)}

    sections = layout["sections"]
    pipeline: Dict[str, Any] = {}

    pipeline["fix_headers"] = vmp_fix_pe_headers_v3(dump_path=dump_path)
    if pipeline["fix_headers"].get("status") != "success":
        return {"status": "error", "step": "fix_headers", "pipeline": pipeline}

    pipeline["deep_clean"] = vmp_deep_clean_vmp(dump_path=dump_path)
    pipeline["pdata_entropy"] = vmp_fix_pdata_entropy(dump_path=dump_path, sections=sections)
    pipeline["verify_strings"] = vmp_verify_strings(dump_path=dump_path)

    file_size = os.path.getsize(dump_path)
    return {
        "status": "success",
        "dump_path": dump_path,
        "is_pe64": layout["is_pe64"],
        "num_sections": layout["num_sections"],
        "file_size_bytes": file_size,
        "file_size_mb": round(file_size / 1048576, 2),
        "pipeline": pipeline,
    }


# ---------------------------------------------------------------------------
# Tool: Full standalone-equivalent unpack pipeline (all-in-one)
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_dump_full_pipeline_v3(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    output_path: str = Field(description="Absolute path for the final dumped/cleaned .exe."),
    save_iat_csv: bool = Field(default=True, description="Also save the resolved IAT as CSV next to the dump."),
    dump_timeout: int = Field(default=180, description="Max seconds for the WriteFile dump phase."),
    scan_iat: bool = Field(default=True, description="Run vmp_scan_iat_real + vmp_rebuild_iat_v3 stages."),
) -> Dict[str, Any]:
    """All-in-one pipeline that replicates the standalone `dump_process` workflow.

    Sequence:
      1. vmp_analyze_protection_full
      2. vmp_dump_pe_writefile   (high-speed, WriteFile inside target)
      3. vmp_fix_pe_headers_v3
      4. vmp_deep_clean_vmp
      5. vmp_fix_pdata_entropy
      6. vmp_scan_iat_real       (optional via scan_iat)
      7. vmp_save_iat_csv        (optional via save_iat_csv)
      8. vmp_rebuild_iat_v3      (optional via scan_iat)
      9. vmp_verify_strings

    Every stage failure is captured in the `pipeline` dict but does not abort
    the rest of the steps unless the dump itself fails.
    """
    pipeline: Dict[str, Any] = {}

    # Step 1: analyze
    a = vmp_analyze_protection_full(session_id=session_id)
    pipeline["analyze"] = a
    if a.get("status") != "success":
        return {"status": "error", "step": "analyze", "pipeline": pipeline}

    sections = a["sections"]

    # Step 2: dump via WriteFile
    d = vmp_dump_pe_writefile(
        session_id=session_id,
        output_path=output_path,
        sections=sections,
        timeout_seconds=dump_timeout,
    )
    pipeline["dump"] = d
    if d.get("status") != "success":
        return {"status": "error", "step": "dump", "pipeline": pipeline}

    # Step 3-5: header cleanup
    pipeline["fix_headers"]   = vmp_fix_pe_headers_v3(dump_path=output_path)
    pipeline["deep_clean"]    = vmp_deep_clean_vmp(dump_path=output_path)
    pipeline["pdata_entropy"] = vmp_fix_pdata_entropy(dump_path=output_path, sections=sections)

    # Step 6-8: IAT reconstruction
    iat_count = 0
    if scan_iat:
        scan = vmp_scan_iat_real(session_id=session_id)
        pipeline["scan_iat"] = {
            k: v for k, v in scan.items() if k != "iat"
        }
        if scan.get("status") == "success" and scan.get("iat"):
            iat = scan["iat"]
            iat_count = len(iat)
            if save_iat_csv:
                csv_path = output_path.replace(".exe", "_iat.csv")
                if csv_path == output_path:
                    csv_path = output_path + "_iat.csv"
                pipeline["save_iat_csv"] = vmp_save_iat_csv(iat=iat, output_csv=csv_path)
            pipeline["rebuild_iat"] = vmp_rebuild_iat_v3(dump_path=output_path, iat=iat)
        else:
            pipeline["scan_iat_warning"] = "No IAT entries found — dump will lack reconstructed imports"

    # Step 9: sanity check
    pipeline["verify_strings"] = vmp_verify_strings(dump_path=output_path)

    final_size = os.path.getsize(output_path) if os.path.exists(output_path) else 0
    return {
        "status": "success",
        "output_path": output_path,
        "module": a["module"]["name"],
        "is_pe64": a["module"]["pe64"],
        "warnings": a.get("warnings", []),
        "iat_entries_rebuilt": iat_count,
        "final_size_bytes": final_size,
        "final_size_mb": round(final_size / 1048576, 2),
        "strings_count": pipeline["verify_strings"].get("strings_count", 0),
        "pipeline": pipeline,
        "next_step": "Load in IDA Pro / x64dbg. If imports are missing, run vmp_resolve_imports.",
    }
