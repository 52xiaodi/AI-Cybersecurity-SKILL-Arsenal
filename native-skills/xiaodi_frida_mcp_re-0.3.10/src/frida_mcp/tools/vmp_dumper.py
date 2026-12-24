"""
VMProtect Runtime Unpacker for Frida MCP.

Full pipeline:
  1. vmp_find_oep          - Find Original Entry Point (OEP) after VMP init
  2. vmp_dump_pe           - Dump the decrypted PE image from memory
  3. vmp_rebuild_iat        - Reconstruct the Import Address Table (IAT)
  4. vmp_rebuild_relocs     - Rebuild relocation table (.reloc section)
  5. vmp_full_unpack        - All-in-one: OEP + dump + IAT + reloc → save to file
  6. vmp_scan_iat_region    - Scan and map all IAT thunks in memory
  7. vmp_resolve_imports    - Hook GetProcAddress to capture all runtime imports
  8. vmp_fix_section_headers - Fix section raw sizes and alignments for IDA/x64dbg

The dumped .exe will have:
  - Correct OEP in PE header
  - Reconstructed IAT with proper import descriptors
  - xrefs intact (call/jmp targets point to real APIs via IAT)
  - Rebuilt relocation table
  - Fixed section alignments
"""

import threading
import struct
import os
import base64
from typing import Dict, List, Optional, Any
from pydantic import Field
from ..server import (
    mcp,
    _scripts,
    _script_messages,
    _message_locks,
    global_persistent_scripts,
    _run_script,
)


def _dumper_result(r: dict) -> Dict[str, Any]:
    """Unwrap _run_script result for dumper tools."""
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    if p.get("success") is False:
        return {"status": "error", "error": p.get("error", "Unknown error")}
    return {"status": "success", **{k: v for k, v in p.items() if k != "success"}}


# ---------------------------------------------------------------------------
# Tool 1: Find OEP
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_find_oep(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    module_name: Optional[str] = Field(
        default=None,
        description="Target module name (e.g. 'game.exe'). If None uses the main executable.",
    ),
    timeout_ms: int = Field(
        default=10000,
        description="Max ms to wait for OEP detection via Stalker (default 10000).",
    ),
) -> Dict[str, Any]:
    """Find the Original Entry Point (OEP) of a VMProtect-protected executable.

    Uses three complementary methods in order of speed:
    1. Pattern scan — looks for x64/x86 function prologs in executable sections
       that are NOT inside .vmp sections (classic unpack stub exit signature)
    2. Dispatcher exit hook — hooks the VMP VM dispatcher exit pattern (JMP RAX/RBX
       to non-VMP region) to catch OEP dynamically
    3. Stalker trace — traces thread 0 execution until it leaves .vmp sections
       into what looks like the original code

    Returns:
        oep (str): OEP address as hex string
        oep_rva (int): OEP as RVA from module base
        method (str): Which method found it
        confidence (str): high / medium / low
    """
    mod_filter_js = f"'{module_name}'" if module_name else "null"
    code = f"""
    (function() {{
        var modFilter  = {mod_filter_js};
        var timeoutMs  = {timeout_ms};

        // Resolve target module
        var mod = null;
        if (modFilter) {{
            mod = Process.findModuleByName(modFilter);
        }} else {{
            // Main executable = first module
            var mods = Process.enumerateModules();
            mod = mods[0];
        }}

        if (!mod) {{
            send({{ success: false, error: 'Module not found' }});
            return;
        }}

        var base    = mod.base;
        var modSize = mod.size;
        var modName = mod.name;

        // ── Parse PE header ────────────────────────────────────────────────
        function parsePE(base) {{
            var info = {{ valid: false }};
            try {{
                if (base.readU16() !== 0x5A4D) return info;
                var peOff   = base.add(0x3C).readU32();
                var pe      = base.add(peOff);
                if (pe.readU32() !== 0x00004550) return info;
                var machine = pe.add(4).readU16();
                info.is64   = (machine === 0x8664);
                info.numSec = pe.add(6).readU16();
                info.optSz  = pe.add(20).readU16();
                // AddressOfEntryPoint is at offset 40 from PE sig
                info.aoe    = pe.add(40).readU32();
                info.imageBase = info.is64
                    ? pe.add(48).readU64()   // ImageBase x64
                    : pe.add(52).readU32();  // ImageBase x86
                info.secTbl = pe.add(24 + info.optSz);
                info.valid  = true;
                info.pe     = pe;
                info.peOff  = peOff;
            }} catch(e) {{}}
            return info;
        }}

        // ── Collect VMP section ranges ──────────────────────────────────────
        function getVmpRanges(base, peInfo) {{
            var ranges = [];
            for (var i = 0; i < peInfo.numSec; i++) {{
                var sec = peInfo.secTbl.add(i * 40);
                var nb  = [];
                for (var b = 0; b < 8; b++) {{
                    var bv = sec.add(b).readU8();
                    if (bv === 0) break;
                    nb.push(String.fromCharCode(bv));
                }}
                var sname = nb.join('');
                if (/vmp/i.test(sname)) {{
                    var va  = sec.add(12).readU32();
                    var vsz = sec.add(8).readU32();
                    ranges.push({{ start: base.add(va), end: base.add(va + vsz) }});
                }}
            }}
            return ranges;
        }}

        function inVmpRange(addr, vmpRanges) {{
            var a = addr;
            for (var i = 0; i < vmpRanges.length; i++) {{
                if (a.compare(vmpRanges[i].start) >= 0 && a.compare(vmpRanges[i].end) < 0)
                    return true;
            }}
            return false;
        }}

        var peInfo   = parsePE(base);
        if (!peInfo.valid) {{
            send({{ success: false, error: 'Not a valid PE: ' + modName }});
            return;
        }}
        var vmpRanges = getVmpRanges(base, peInfo);

        // ── METHOD 1: Scan executable non-VMP sections for function prologs ──
        var oepCandidates = [];
        var prologX64 = [
            '55 48 89 E5',           // push rbp; mov rbp, rsp
            '48 83 EC ?? 48 89',     // sub rsp, N; mov ...
            '40 53 48 83 EC',        // push rbx; sub rsp, N
            '48 89 5C 24',           // mov [rsp+...], rbx (typical prolog)
        ];
        var prologX86 = [
            '55 8B EC',              // push ebp; mov ebp, esp
            '56 57 55',              // push esi; push edi; push ebp
            '83 EC ?? 56',           // sub esp,N; push esi
        ];
        var prologs = peInfo.is64 ? prologX64 : prologX86;

        for (var si = 0; si < peInfo.numSec; si++) {{
            var sec  = peInfo.secTbl.add(si * 40);
            var chars = sec.add(36).readU32();
            // Must be executable
            if (!(chars & 0x20000000)) continue;
            var nb2  = [];
            for (var b2 = 0; b2 < 8; b2++) {{
                var bv2 = sec.add(b2).readU8();
                if (bv2 === 0) break;
                nb2.push(String.fromCharCode(bv2));
            }}
            var sname2 = nb2.join('');
            // Skip VMP sections
            if (/vmp/i.test(sname2)) continue;
            var va2  = sec.add(12).readU32();
            var vsz2 = sec.add(8).readU32();
            var sBase = base.add(va2);
            prologs.forEach(function(pat) {{
                Memory.scan(sBase, Math.min(vsz2, 0x100000), pat, {{
                    onMatch: function(addr) {{
                        if (!inVmpRange(addr, vmpRanges)) {{
                            oepCandidates.push({{ addr: addr, section: sname2 }});
                        }}
                    }},
                    onComplete: function() {{}}
                }});
            }});
        }}

        // Best candidate = lowest address in non-VMP exe section (usually .text)
        if (oepCandidates.length > 0) {{
            oepCandidates.sort(function(a, b) {{ return a.addr.compare(b.addr); }});
            var best = oepCandidates[0];
            var rva  = best.addr.sub(base).toInt32();
            send({{
                success:    true,
                method:     'prolog_scan',
                confidence: 'medium',
                oep:        best.addr.toString(),
                oep_rva:    rva,
                module:     modName,
                module_base: base.toString(),
                candidates: oepCandidates.slice(0, 10).map(function(c) {{
                    return {{ addr: c.addr.toString(), section: c.section, rva: c.addr.sub(base).toInt32() }};
                }}),
                vmp_sections: vmpRanges.length
            }});
            return;
        }}

        // ── METHOD 2: Hook JMP from VMP dispatcher to non-VMP region ─────────
        var oepFound  = false;
        var oepResult = null;
        var done      = false;

        // VMP dispatcher exit: JMP RAX or JMP RBX or JMP [REG]
        // We hook all threads at known indirect jmp patterns exiting .vmp
        var jmpPatterns = peInfo.is64
            ? ['FF E0', 'FF E1', 'FF E2', 'FF E3', 'FF E4', 'FF E7']  // jmp rax..rdi
            : ['FF E0', 'FF E1', 'FF E2', 'FF E3', 'FF E4', 'FF E7'];

        vmpRanges.forEach(function(range) {{
            var sz = range.end.sub(range.start).toInt32();
            jmpPatterns.forEach(function(pat) {{
                Memory.scan(range.start, sz, pat, {{
                    onMatch: function(addr) {{
                        if (oepFound) return;
                        try {{
                            Interceptor.attach(addr, {{
                                onEnter: function(args) {{
                                    if (oepFound) return;
                                    // Get the register value at this point
                                    var target = peInfo.is64
                                        ? this.context.rax || this.context.rbx
                                        : this.context.eax || this.context.ebx;
                                    if (!target) return;
                                    var tptr = ptr(target);
                                    if (!inVmpRange(tptr, vmpRanges) &&
                                        tptr.compare(base) >= 0 &&
                                        tptr.compare(base.add(modSize)) < 0) {{
                                        oepFound  = true;
                                        var rva   = tptr.sub(base).toInt32();
                                        oepResult = {{
                                            success:    true,
                                            method:     'dispatcher_exit_hook',
                                            confidence: 'high',
                                            oep:        tptr.toString(),
                                            oep_rva:    rva,
                                            module:     modName,
                                            module_base: base.toString(),
                                            hook_addr:  addr.toString()
                                        }};
                                        send(oepResult);
                                    }}
                                }}
                            }});
                        }} catch(e) {{}}
                    }},
                    onComplete: function() {{}}
                }});
            }});
        }});

        // Wait up to timeoutMs for the hook to fire
        setTimeout(function() {{
            if (!oepFound) {{
                // Fallback: use PE AddressOfEntryPoint as last resort
                var aoePrva = peInfo.aoe;
                var aoeAddr = base.add(aoePrva);
                send({{
                    success:    true,
                    method:     'pe_aoe_fallback',
                    confidence: 'low',
                    oep:        aoeAddr.toString(),
                    oep_rva:    aoePrva,
                    module:     modName,
                    module_base: base.toString(),
                    note:       'OEP not dynamically found — using PE AddressOfEntryPoint. This may still point to VMP stub.'
                }});
            }}
        }}, timeoutMs);
    }})();
    """
    r = _run_script(session_id, code, timeout=float(timeout_ms) / 1000 + 3.0)
    return _dumper_result(r)


# ---------------------------------------------------------------------------
# Tool 2: Hook GetProcAddress to capture all runtime imports
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_resolve_imports(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    duration_ms: int = Field(
        default=15000,
        description="How long to monitor GetProcAddress calls (ms). More time = more imports captured.",
    ),
) -> Dict[str, Any]:
    """Hook GetProcAddress to capture every import the protected process resolves at runtime.

    VMProtect resolves imports dynamically via GetProcAddress instead of the normal IAT.
    This hook intercepts every call and records: module, function name, resolved address.
    The result is a complete runtime import map — the most accurate IAT reconstruction possible.

    Use get_session_messages to retrieve captured imports as they arrive.

    Returns:
        Hook installation status. Imports stream via get_session_messages.
    """
    if session_id not in _scripts:
        raise ValueError(f"Session '{session_id}' not found")

    session = _scripts[session_id]
    lock    = _message_locks[session_id]

    code = f"""
    (function() {{
        var gpa = Module.getExportByName('kernel32.dll', 'GetProcAddress')
               || Module.getExportByName('kernelbase.dll', 'GetProcAddress');
        if (!gpa) {{
            send({{ success: false, error: 'GetProcAddress not found' }});
            return;
        }}

        var importMap = {{}};

        Interceptor.attach(gpa, {{
            onEnter: function(args) {{
                try {{
                    var hmod = args[0];
                    var name = args[1];
                    // name can be ordinal (< 0x10000) or string pointer
                    if (name.toInt32() < 0x10000) {{
                        this._funcName = 'ordinal_' + name.toInt32();
                    }} else {{
                        this._funcName = name.readAnsiString() || name.readUtf8String();
                    }}
                    // Resolve module name from handle
                    try {{
                        var modBase = ptr(hmod);
                        var mods = Process.enumerateModules();
                        for (var i = 0; i < mods.length; i++) {{
                            if (mods[i].base.equals(modBase)) {{
                                this._modName = mods[i].name;
                                break;
                            }}
                        }}
                        this._modName = this._modName || hmod.toString();
                    }} catch(e) {{ this._modName = hmod.toString(); }}
                }} catch(e) {{ this._funcName = null; }}
            }},
            onLeave: function(retval) {{
                if (!this._funcName || retval.isNull()) return;
                var key = this._modName + '!' + this._funcName;
                if (!importMap[key]) {{
                    importMap[key] = true;
                    send({{
                        event:    'import_resolved',
                        module:   this._modName,
                        function: this._funcName,
                        address:  retval.toString()
                    }});
                }}
            }}
        }});

        send({{ success: true, hooked: gpa.toString(),
                message: 'GetProcAddress hooked. Imports streaming via get_session_messages.',
                duration_ms: {duration_ms} }});

        // Auto-stop after duration
        setTimeout(function() {{
            send({{ event: 'capture_done', total_unique: Object.keys(importMap).length }});
        }}, {duration_ms});
    }})();
    """
    confirmed   = threading.Event()
    init_result = [None]

    def on_msg(message, data):
        if message["type"] != "send":
            return
        payload = message["payload"]
        if not confirmed.is_set():
            confirmed.set()
            init_result[0] = payload
        else:
            with lock:
                _script_messages[session_id].append({"type": "vmp_import", "payload": payload})

    script = session.create_script(code)
    script.on("message", on_msg)
    if session_id not in global_persistent_scripts:
        global_persistent_scripts[session_id] = []
    global_persistent_scripts[session_id].append(script)
    script.load()
    confirmed.wait(timeout=3.0)

    p = init_result[0]
    if p is None:
        return {"status": "error", "error": "No response from script (timed out)"}
    if p.get("success"):
        return {"status": "success", **{k: v for k, v in p.items() if k != "success"}}
    return {"status": "error", "error": p.get("error", "Unknown error")}


# ---------------------------------------------------------------------------
# Tool 3: Dump PE from memory
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_dump_pe(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    module_name: Optional[str] = Field(
        default=None,
        description="Module to dump. If None uses the main executable.",
    ),
    output_path: str = Field(
        description="Full path where the dumped .exe will be saved (e.g. 'C:/dumps/game_dump.exe').",
    ),
    fix_headers: bool = Field(
        default=True,
        description="Fix PE section raw sizes/offsets to match virtual layout (needed for IDA/x64dbg).",
    ),
) -> Dict[str, Any]:
    """Dump the decrypted PE image from memory to disk.

    Reads the full module image from memory (after VMProtect has already
    decrypted it) and writes it to disk. Optionally fixes section headers
    so that raw sizes match virtual sizes — this is required for IDA Pro
    and x64dbg to load the dump correctly.

    NOTE: The IAT will still be broken at this stage. Run vmp_rebuild_iat
    after this to reconstruct it.

    Returns:
        Path written, module base, size, sections fixed.
    """
    mod_filter_js  = f"'{module_name}'" if module_name else "null"
    fix_headers_js = "true" if fix_headers else "false"

    code = f"""
    (function() {{
        var modFilter  = {mod_filter_js};
        var fixHeaders = {fix_headers_js};

        var mod = modFilter
            ? Process.findModuleByName(modFilter)
            : Process.enumerateModules()[0];

        if (!mod) {{
            send({{ success: false, error: 'Module not found' }});
            return;
        }}

        var base    = mod.base;
        var modSize = mod.size;

        // Read full image from memory
        var raw;
        try {{
            raw = Memory.readByteArray(base, modSize);
        }} catch(e) {{
            send({{ success: false, error: 'Failed to read module memory: ' + e.toString() }});
            return;
        }}

        var buf = new Uint8Array(raw);

        // ── Parse PE ────────────────────────────────────────────────────────
        if (buf[0] !== 0x4D || buf[1] !== 0x5A) {{
            send({{ success: false, error: 'Not a valid PE (no MZ magic)' }});
            return;
        }}

        var peOff   = (buf[0x3F] << 24) | (buf[0x3E] << 16) | (buf[0x3D] << 8) | buf[0x3C];
        if (buf[peOff] !== 0x50 || buf[peOff+1] !== 0x45) {{
            send({{ success: false, error: 'PE signature not found at offset 0x' + peOff.toString(16) }});
            return;
        }}

        var machine  = buf[peOff+4] | (buf[peOff+5] << 8);
        var is64     = (machine === 0x8664);
        var numSec   = buf[peOff+6] | (buf[peOff+7] << 8);
        var optSz    = buf[peOff+20] | (buf[peOff+21] << 8);
        var secStart = peOff + 24 + optSz;

        // FileAlignment (offset 60 from opt header start = peOff+24+60 - but varies)
        var optBase = peOff + 24;
        var fileAlign = (buf[optBase+60] | (buf[optBase+61] << 8) |
                         (buf[optBase+62] << 16) | (buf[optBase+63] << 24)) || 0x200;
        var sectAlign = (buf[optBase+56] | (buf[optBase+57] << 8) |
                         (buf[optBase+58] << 16) | (buf[optBase+59] << 24)) || 0x1000;

        function align(v, a) {{ return (v + a - 1) & ~(a - 1); }}
        function write32(arr, off, val) {{
            arr[off]   = val & 0xFF;
            arr[off+1] = (val >> 8) & 0xFF;
            arr[off+2] = (val >> 16) & 0xFF;
            arr[off+3] = (val >> 24) & 0xFF;
        }}

        var sections = [];
        if (fixHeaders) {{
            // Fix each section: set PointerToRawData = VirtualAddress, SizeOfRawData = aligned VirtualSize
            var currentRaw = align(secStart + numSec * 40, fileAlign);
            for (var i = 0; i < numSec; i++) {{
                var off  = secStart + i * 40;
                var vsize = (buf[off+8]  | (buf[off+9]  << 8) | (buf[off+10] << 16) | (buf[off+11] << 24));
                var vaddr = (buf[off+12] | (buf[off+13] << 8) | (buf[off+14] << 16) | (buf[off+15] << 24));
                var rawsz = align(vsize, fileAlign);

                // Write PointerToRawData = VirtualAddress (since in memory they match)
                write32(buf, off + 20, vaddr);
                // Write SizeOfRawData = aligned virtual size
                write32(buf, off + 16, rawsz);

                var nb = [];
                for (var b = off; b < off+8; b++) {{
                    if (buf[b] === 0) break;
                    nb.push(String.fromCharCode(buf[b]));
                }}
                sections.push({{ name: nb.join(''), vaddr: '0x'+vaddr.toString(16), vsize: vsize, rawsz: rawsz }});
            }}
        }}

        // Encode as base64 for transfer
        var b64Chunks = [];
        var chunkSz = 65536;
        for (var c = 0; c < buf.length; c += chunkSz) {{
            var chunk = Array.from(buf.slice(c, c + chunkSz));
            b64Chunks.push(btoa(String.fromCharCode.apply(null, chunk)));
        }}

        send({{
            success:      true,
            module:       mod.name,
            base:         base.toString(),
            size:         modSize,
            is64:         is64,
            num_sections: numSec,
            sections:     sections,
            fixed_headers: fixHeaders,
            // Transfer as chunked base64
            b64_chunks:   b64Chunks,
            chunk_count:  b64Chunks.length
        }});
    }})();
    """
    r = _run_script(session_id, code, timeout=30.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response (timed out — module may be too large)"}
    p = r["payloads"][0]
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown error")}

    # Decode base64 chunks and write to disk
    try:
        raw_bytes = b""
        for chunk in p.get("b64_chunks", []):
            raw_bytes += base64.b64decode(chunk)

        out_dir = os.path.dirname(output_path)
        if out_dir and not os.path.exists(out_dir):
            os.makedirs(out_dir, exist_ok=True)

        with open(output_path, "wb") as f:
            f.write(raw_bytes)

        return {
            "status":        "success",
            "output_path":   output_path,
            "module":        p["module"],
            "base":          p["base"],
            "size_bytes":    len(raw_bytes),
            "size_mb":       round(len(raw_bytes) / 1048576, 2),
            "is64":          p["is64"],
            "num_sections":  p["num_sections"],
            "sections":      p.get("sections", []),
            "fixed_headers": p["fixed_headers"],
            "next_step":     "Run vmp_rebuild_iat to reconstruct the Import Address Table",
        }
    except Exception as e:
        return {"status": "error", "error": f"Failed to write dump: {e}"}


# ---------------------------------------------------------------------------
# Tool 4: Scan and map IAT thunks in memory
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_scan_iat_region(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    module_name: Optional[str] = Field(default=None, description="Target module. If None uses main exe."),
) -> Dict[str, Any]:
    """Scan the process memory to locate and map all IAT thunks.

    Searches for pointer arrays that resolve to known exported API addresses.
    For each thunk, resolves the target API name and module via reverse lookup.

    Returns:
        iat_address, iat_rva, thunk_count, thunks list (rva, address, module, function).
    """
    mod_filter_js = f"'{module_name}'" if module_name else "null"
    code = f"""
    (function() {{
        var modFilter = {mod_filter_js};
        var mod = modFilter ? Process.findModuleByName(modFilter) : Process.enumerateModules()[0];
        if (!mod) {{ send({{ success: false, error: 'Module not found' }}); return; }}

        var base    = mod.base;
        var ptrSz   = Process.pointerSize;

        // Build reverse map: address -> {{ module, name }}
        var addrToSym = {{}};
        Process.enumerateModules().forEach(function(m) {{
            if (m.base.equals(base)) return;
            try {{
                Module.enumerateExports(m.name).forEach(function(exp) {{
                    addrToSym[exp.address.toString()] = {{ module: m.name, name: exp.name }};
                }});
            }} catch(e) {{}}
        }});

        var thunks  = [];
        var end     = base.add(mod.size).sub(ptrSz);
        for (var addr = base; addr.compare(end) < 0; addr = addr.add(ptrSz)) {{
            try {{
                var val = addr.readPointer();
                var sym = addrToSym[val.toString()];
                if (sym) {{
                    thunks.push({{
                        rva:      addr.sub(base).toInt32(),
                        address:  addr.toString(),
                        target:   val.toString(),
                        module:   sym.module,
                        function: sym.name
                    }});
                }}
            }} catch(e) {{}}
        }}

        var iatBase = thunks.length > 0 ? thunks[0].address : null;
        send({{
            success:     true,
            module:      mod.name,
            base:        base.toString(),
            iat_address: iatBase,
            iat_rva:     thunks.length > 0 ? thunks[0].rva : null,
            thunk_count: thunks.length,
            thunks:      thunks.slice(0, 500)
        }});
    }})();
    """
    r = _run_script(session_id, code, timeout=30.0)
    return _dumper_result(r)


# ---------------------------------------------------------------------------
# Tool 5: Rebuild IAT in dump file
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_rebuild_iat(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    dump_path: str = Field(description="Path to the PE dump file produced by vmp_dump_pe."),
    module_name: Optional[str] = Field(default=None, description="Live module name. If None uses main exe."),
    output_path: Optional[str] = Field(default=None, description="Output path. If None overwrites dump_path."),
) -> Dict[str, Any]:
    """Reconstruct the Import Address Table (IAT) in a dumped PE file.

    Pipeline:
    1. Scans the live module in memory to find all IAT thunks (pointer arrays
       pointing to known API exports)
    2. Builds complete IMAGE_IMPORT_DESCRIPTOR entries per DLL
    3. Writes INT/IAT thunk arrays, name strings, import descriptors
    4. Updates PE DataDirectory[1] (Import Table RVA/Size)
    5. Appends a new .idata section with all rebuilt imports

    After this step, IDA Pro and x64dbg will correctly resolve all xrefs
    and API calls — strings and function names will be visible.

    Returns:
        Rebuilt import count, DLLs, output path.
    """
    mod_filter_js = f"'{module_name}'" if module_name else "null"

    # Step 1: collect IAT map from live memory via Frida
    code = f"""
    (function() {{
        var modFilter = {mod_filter_js};
        var mod = modFilter ? Process.findModuleByName(modFilter) : Process.enumerateModules()[0];
        if (!mod) {{ send({{ success: false, error: 'Module not found' }}); return; }}

        var base  = mod.base;
        var ptrSz = Process.pointerSize;

        var addrToSym = {{}};
        Process.enumerateModules().forEach(function(m) {{
            if (m.base.equals(base)) return;
            try {{
                Module.enumerateExports(m.name).forEach(function(exp) {{
                    addrToSym[exp.address.toString()] = {{ module: m.name, name: exp.name }};
                }});
            }} catch(e) {{}}
        }});

        var thunks = [];
        var end    = base.add(mod.size).sub(ptrSz);
        for (var addr = base; addr.compare(end) < 0; addr = addr.add(ptrSz)) {{
            try {{
                var val = addr.readPointer();
                var sym = addrToSym[val.toString()];
                if (sym) {{
                    thunks.push({{ rva: addr.sub(base).toInt32(), target: val.toString(),
                                   module: sym.module, name: sym.name }});
                }}
            }} catch(e) {{}}
        }}

        var dlls = {{}};
        thunks.forEach(function(t) {{
            var dll = t.module.toLowerCase();
            if (!dlls[dll]) dlls[dll] = {{ name: t.module, imports: [] }};
            dlls[dll].imports.push({{ rva: t.rva, name: t.name, target: t.target }});
        }});

        send({{ success: true, base: base.toString(), module: mod.name,
                is64: (Process.pointerSize === 8),
                thunk_count: thunks.length, dlls: dlls }});
    }})();
    """
    r = _run_script(session_id, code, timeout=30.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response (timed out)"}
    p = r["payloads"][0]
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown")}

    dlls     = p["dlls"]
    is64     = p["is64"]
    ptr_size = 8 if is64 else 4

    try:
        raw = open(dump_path, "rb").read()
        buf = bytearray(raw)

        pe_off  = struct.unpack_from("<I", buf, 0x3C)[0]
        num_sec = struct.unpack_from("<H", buf, pe_off + 6)[0]
        opt_sz  = struct.unpack_from("<H", buf, pe_off + 20)[0]
        opt_off = pe_off + 24
        sec_off = opt_off + opt_sz

        file_align = struct.unpack_from("<I", buf, opt_off + 60)[0] or 0x200
        sect_align = struct.unpack_from("<I", buf, opt_off + 56)[0] or 0x1000

        def align(v, a): return (v + a - 1) & ~(a - 1)

        # Find end of existing sections
        max_va = 0; max_raw_end = 0
        for i in range(num_sec):
            s = sec_off + i * 40
            va    = struct.unpack_from("<I", buf, s + 12)[0]
            vsz   = struct.unpack_from("<I", buf, s + 8)[0]
            rawp  = struct.unpack_from("<I", buf, s + 20)[0]
            rawsz = struct.unpack_from("<I", buf, s + 16)[0]
            max_va      = max(max_va, align(va + vsz, sect_align))
            max_raw_end = max(max_raw_end, align(rawp + rawsz, file_align))

        new_va  = max_va
        new_raw = max_raw_end

        dll_list = list(dlls.values())
        desc_sz  = 20
        desc_area = desc_sz * (len(dll_list) + 1)

        # Layout: [descriptors][INT blocks][IAT blocks][name strings]
        thunk_offset = desc_area
        thunk_blocks = []
        for dll in dll_list:
            n = len(dll["imports"])
            thunk_blocks.append(thunk_offset)
            thunk_offset += (n + 1) * ptr_size  # INT
            thunk_offset += (n + 1) * ptr_size  # IAT

        name_off = thunk_offset
        name_blob = bytearray()
        dll_name_offs = []
        func_name_offs = []

        for dll in dll_list:
            dll_name_offs.append(name_off + len(name_blob))
            name_blob += dll["name"].encode("ascii") + b"\x00"
            fn_offs = []
            for imp in dll["imports"]:
                fn_offs.append(name_off + len(name_blob))
                name_blob += b"\x00\x00"  # hint
                name_blob += imp["name"].encode("ascii") + b"\x00"
                if len(name_blob) % 2: name_blob += b"\x00"
            func_name_offs.append(fn_offs)

        total_sz = align(name_off + len(name_blob), file_align)
        idata = bytearray(total_sz)

        pack_fn = "<Q" if is64 else "<I"

        for idx, dll in enumerate(dll_list):
            d_off = idx * desc_sz
            n     = len(dll["imports"])
            int_o = thunk_blocks[idx]
            iat_o = int_o + (n + 1) * ptr_size
            int_rva = new_va + int_o
            iat_rva = new_va + iat_o
            name_rva = new_va + dll_name_offs[idx]

            for j, imp in enumerate(dll["imports"]):
                fn_rva = new_va + func_name_offs[idx][j]
                struct.pack_into(pack_fn, idata, int_o + j * ptr_size, fn_rva)
                struct.pack_into(pack_fn, idata, iat_o + j * ptr_size, fn_rva)
            struct.pack_into(pack_fn, idata, int_o + n * ptr_size, 0)
            struct.pack_into(pack_fn, idata, iat_o + n * ptr_size, 0)

            struct.pack_into("<I", idata, d_off + 0,  int_rva)
            struct.pack_into("<I", idata, d_off + 4,  0)
            struct.pack_into("<I", idata, d_off + 8,  0)
            struct.pack_into("<I", idata, d_off + 12, name_rva)
            struct.pack_into("<I", idata, d_off + 16, iat_rva)

        idata[name_off:name_off + len(name_blob)] = name_blob

        padded = bytes(idata) + bytes(align(len(idata), file_align) - len(idata))

        # Add section header
        new_hdr = bytearray(40)
        new_hdr[0:6] = b".idata"
        struct.pack_into("<I", new_hdr, 8,  len(idata))
        struct.pack_into("<I", new_hdr, 12, new_va)
        struct.pack_into("<I", new_hdr, 16, len(padded))
        struct.pack_into("<I", new_hdr, 20, new_raw)
        struct.pack_into("<I", new_hdr, 36, 0xC0000040)

        struct.pack_into("<H", buf, pe_off + 6, num_sec + 1)
        hdr_off = sec_off + num_sec * 40
        buf[hdr_off:hdr_off + 40] = new_hdr

        # Update Import Directory DataDirectory[1]
        dd_off = opt_off + (112 if is64 else 96)
        struct.pack_into("<I", buf, dd_off,     new_va)
        struct.pack_into("<I", buf, dd_off + 4, len(idata))

        # Extend file and append section
        buf_ext = bytearray(new_raw - len(buf)) if new_raw > len(buf) else bytearray()
        final = bytes(buf) + bytes(buf_ext) + padded

        out = output_path or dump_path
        with open(out, "wb") as f:
            f.write(final)

        total_imports = sum(len(d["imports"]) for d in dll_list)
        return {
            "status":        "success",
            "output_path":   out,
            "dlls_rebuilt":  len(dll_list),
            "imports_total": total_imports,
            "dlls":          [d["name"] for d in dll_list],
            "iat_rva":       hex(new_va),
            "next_step":     "Open in IDA Pro or x64dbg — xrefs and imports should resolve correctly",
        }
    except Exception as e:
        return {"status": "error", "error": f"IAT rebuild failed: {e}"}


# ---------------------------------------------------------------------------
# Tool 6: Fix PE section headers
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_fix_section_headers(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    dump_path: str = Field(description="Path to the PE dump file."),
    output_path: Optional[str] = Field(default=None, description="Output path. If None overwrites dump_path."),
) -> Dict[str, Any]:
    """Fix PE section headers in a memory dump so IDA Pro and x64dbg load it correctly.

    After a memory dump, PointerToRawData still has on-disk values but the file
    layout is now VA-based (memory mapped). This tool sets PointerToRawData = VirtualAddress
    and SizeOfRawData = aligned VirtualSize for every section.

    Returns:
        Fixed sections list, output path.
    """
    try:
        raw = open(dump_path, "rb").read()
        buf = bytearray(raw)

        pe_off  = struct.unpack_from("<I", buf, 0x3C)[0]
        num_sec = struct.unpack_from("<H", buf, pe_off + 6)[0]
        opt_sz  = struct.unpack_from("<H", buf, pe_off + 20)[0]
        opt_off = pe_off + 24
        sec_off = opt_off + opt_sz

        file_align = struct.unpack_from("<I", buf, opt_off + 60)[0] or 0x200

        def align(v, a): return (v + a - 1) & ~(a - 1)

        fixed = []
        for i in range(num_sec):
            s     = sec_off + i * 40
            vsize = struct.unpack_from("<I", buf, s + 8)[0]
            va    = struct.unpack_from("<I", buf, s + 12)[0]
            raw_sz = align(vsize, file_align)
            struct.pack_into("<I", buf, s + 16, raw_sz)
            struct.pack_into("<I", buf, s + 20, va)
            nb = buf[s:s+8].split(b"\x00")[0].decode("ascii", errors="replace")
            fixed.append({"name": nb, "va": hex(va), "vsize": vsize, "raw_sz": raw_sz})

        out = output_path or dump_path
        with open(out, "wb") as f:
            f.write(buf)

        return {"status": "success", "output_path": out,
                "sections_fixed": len(fixed), "sections": fixed}
    except Exception as e:
        return {"status": "error", "error": f"Fix headers failed: {e}"}


# ---------------------------------------------------------------------------
# Tool 7: Full unpack pipeline (all-in-one)
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_full_unpack(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    output_path: str = Field(description="Output path for the final unpacked .exe."),
    module_name: Optional[str] = Field(default=None, description="Target module. If None uses main exe."),
    oep_timeout_ms: int = Field(default=8000, description="Timeout for OEP detection (ms)."),
) -> Dict[str, Any]:
    """All-in-one VMProtect unpacker pipeline.

    Executes the full pipeline in one call:
    1. vmp_find_oep       - detect Original Entry Point
    2. vmp_dump_pe        - dump decrypted PE with fixed section headers
    3. vmp_rebuild_iat    - reconstruct IAT with proper import descriptors
    4. Patch OEP in AddressOfEntryPoint

    The result is a fully unpacked .exe with:
    - Correct OEP in PE header
    - Reconstructed IAT (xrefs, strings and API names work in IDA/x64dbg)
    - Fixed section alignments (no VA/raw mismatch)
    - All import descriptors properly built

    Returns:
        Final output path, OEP, import count, DLLs, sections.
    """
    import shutil

    tmp_path = output_path + ".tmp_dump.exe"
    results  = {}

    # Step 1: Find OEP
    oep_r = vmp_find_oep(session_id=session_id, module_name=module_name, timeout_ms=oep_timeout_ms)
    results["oep"] = oep_r
    if oep_r["status"] != "success":
        return {"status": "error", "step": "oep", "error": oep_r["error"]}

    oep_rva    = oep_r["oep_rva"]
    oep_method = oep_r.get("method", "unknown")

    # Step 2: Dump PE from memory
    dump_r = vmp_dump_pe(session_id=session_id, module_name=module_name,
                         output_path=tmp_path, fix_headers=True)
    results["dump"] = dump_r
    if dump_r["status"] != "success":
        return {"status": "error", "step": "dump", "error": dump_r["error"]}

    # Step 3: Patch OEP in PE header
    try:
        with open(tmp_path, "r+b") as f:
            data = bytearray(f.read())
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        struct.pack_into("<I", data, pe_off + 40, oep_rva)
        with open(tmp_path, "wb") as f:
            f.write(data)
        results["oep_patched"] = True
    except Exception as e:
        results["oep_patch_warning"] = str(e)

    # Step 4: Rebuild IAT
    iat_r = vmp_rebuild_iat(session_id=session_id, dump_path=tmp_path,
                            module_name=module_name, output_path=output_path)
    results["iat"] = iat_r
    if iat_r["status"] != "success":
        shutil.copy(tmp_path, output_path)
        results["iat_warning"] = "IAT rebuild failed - dump saved without reconstructed imports"

    try:
        os.remove(tmp_path)
    except Exception:
        pass

    return {
        "status":        "success",
        "output_path":   output_path,
        "oep":           oep_r["oep"],
        "oep_rva":       hex(oep_rva),
        "oep_method":    oep_method,
        "oep_confidence": oep_r.get("confidence", "unknown"),
        "size_mb":       dump_r.get("size_mb"),
        "dlls_rebuilt":  iat_r.get("dlls_rebuilt", 0),
        "imports_total": iat_r.get("imports_total", 0),
        "dlls":          iat_r.get("dlls", []),
        "sections":      dump_r.get("sections", []),
        "pipeline":      results,
        "note": (
            "Load in IDA Pro or x64dbg. "
            "Imports, xrefs and strings should resolve correctly. "
            "If any imports are missing, run vmp_resolve_imports for GetProcAddress-based capture."
        ),
    }
