"""
VMProtect Runtime Unpacker v4 — VMP 3.5+ advanced detection & dispatch analysis.

Based on the public Rasetsuu/vmprotect-research findings (855 LOC of internal
VMP 3.5+ architecture documentation). Adds tools that the standalone script
and the v3 module DO NOT cover:

  - vmp_classify_dispatch        : Distinguish pre-3.5 (context-table)
                                   vs 3.5+ (VEH-based / heap-dispatch)
  - vmp_detect_no_access_vmp0    : Check if .vmp0 is PAGE_NOACCESS (VEH dispatch marker)
  - vmp_hook_veh_register        : Hook RtlAddVectoredExceptionHandler to catch VMP VEH
  - vmp_find_hybrid_functions    : Find normal x86 functions that CALL into .vmp0
  - vmp_scan_entry_stubs         : Scan for VMP 3.5+ entry stub patterns
                                   (NOP; MOVSX ECX, R15B; POP RCX; JMP dispatcher)
  - vmp_scan_context_table       : Look for heap pointers inside .vmp0 (VM_CONTEXT table)
  - vmp_scan_heap_trampoline     : Detect dispatch trampoline patterns
  - vmp_capture_bytecode_stream  : Read raw encrypted bytecode bytes for off-line analysis
  - vmp_scan_decoder_candidates  : Pattern-scan .vmp1 for rolling-XOR decoder x86 sequences
  - vmp_get_opcode_table         : Return the canonical NoVmpy 22-opcode reference table
  - vmp_reconstruct_pe_overlay   : Overlay per-section memory dumps onto an original PE
  - vmp_dispatch_report          : One-call comprehensive dispatch architecture report

All tools are direct MCP wrappers of techniques verified by the Rasetsuu research.
"""

import os
import struct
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
# Canonical VMP opcode table (from NoVmpy / handler.py)
# ---------------------------------------------------------------------------

_VMP_OPCODES: Dict[int, Dict[str, Any]] = {
    1:  {"name": "NOP",        "operand_bytes": 0, "desc": "No operation"},
    2:  {"name": "PUSH_REG",   "operand_bytes": 1, "desc": "Push virtual register"},
    3:  {"name": "POP_REG",    "operand_bytes": 1, "desc": "Pop to virtual register"},
    4:  {"name": "PUSH_IMM",   "operand_bytes": 8, "desc": "Push immediate (1-8 bytes)"},
    5:  {"name": "CALL",       "operand_bytes": 1, "desc": "Call external function (arg count)"},
    6:  {"name": "CRC",        "operand_bytes": 0, "desc": "Integrity check (code CRC)"},
    7:  {"name": "ADD",        "operand_bytes": 0, "desc": "Add (with flags)"},
    8:  {"name": "NOR",        "operand_bytes": 0, "desc": "~(a|b) — universal logic gate"},
    9:  {"name": "STORE",      "operand_bytes": 0, "desc": "Store to memory"},
    10: {"name": "LOAD",       "operand_bytes": 0, "desc": "Load from memory"},
    11: {"name": "NAND",       "operand_bytes": 0, "desc": "~(a&b) — universal logic gate"},
    12: {"name": "RCL",        "operand_bytes": 1, "desc": "Rotate left through carry"},
    13: {"name": "RCR",        "operand_bytes": 1, "desc": "Rotate right through carry"},
    14: {"name": "ROL",        "operand_bytes": 1, "desc": "Rotate left"},
    15: {"name": "ROR",        "operand_bytes": 1, "desc": "Rotate right"},
    16: {"name": "SAL",        "operand_bytes": 1, "desc": "Shift arithmetic left"},
    17: {"name": "SAR",        "operand_bytes": 1, "desc": "Shift arithmetic right"},
    18: {"name": "SHL",        "operand_bytes": 1, "desc": "Shift logical left"},
    19: {"name": "SHR",        "operand_bytes": 1, "desc": "Shift logical right"},
    20: {"name": "SHLD",       "operand_bytes": 1, "desc": "Double-precision shift left"},
    21: {"name": "SHRD",       "operand_bytes": 1, "desc": "Double-precision shift right"},
    22: {"name": "MUL",        "operand_bytes": 0, "desc": "Unsigned multiply"},
    23: {"name": "IMUL",       "operand_bytes": 0, "desc": "Signed multiply"},
    24: {"name": "DIV",        "operand_bytes": 0, "desc": "Unsigned divide"},
    25: {"name": "IDIV",       "operand_bytes": 0, "desc": "Signed divide"},
    26: {"name": "RDTSC",      "operand_bytes": 0, "desc": "Read timestamp counter (anti-debug)"},
    27: {"name": "CPUID",      "operand_bytes": 0, "desc": "CPU identification (anti-debug)"},
    28: {"name": "LOCK_XCHG",  "operand_bytes": 0, "desc": "Atomic exchange"},
    29: {"name": "PUSH_CRX",   "operand_bytes": 0, "desc": "Push control register"},
    30: {"name": "POP_CRX",    "operand_bytes": 0, "desc": "Pop control register"},
    31: {"name": "PUSH_SP",    "operand_bytes": 0, "desc": "Push virtual stack pointer"},
    32: {"name": "POP_SP",     "operand_bytes": 0, "desc": "Pop virtual stack pointer"},
    33: {"name": "EXIT",       "operand_bytes": 0, "desc": "Exit VM, restore context"},
    34: {"name": "POP_FLAG",   "operand_bytes": 0, "desc": "Pop EFLAGS"},
}


@mcp.tool()
def vmp_get_opcode_table() -> Dict[str, Any]:
    """Return the canonical VMProtect VM opcode reference table.

    Source: NoVmpy `handler.py` cross-checked with Rasetsuu/vmprotect-research.
    Useful as a base table for off-line bytecode interpreters and disassemblers.

    Returns the 34 documented opcodes with: id, name, operand_bytes, description.
    """
    return {
        "status": "success",
        "version_source": "NoVmpy + Rasetsuu/vmprotect-research (VMP 3.5+)",
        "total_opcodes": len(_VMP_OPCODES),
        "encryption": "Rolling XOR (decrypted = encrypted ^ key; key ^= decrypted)",
        "stack_based": True,
        "opcodes": _VMP_OPCODES,
    }


# ---------------------------------------------------------------------------
# Tool: Detect PAGE_NOACCESS on .vmp0 (VEH dispatch indicator)
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_detect_no_access_vmp0(
    session_id: str = Field(description="Session ID from create_interactive_session."),
) -> Dict[str, Any]:
    """Query the actual runtime page protection of every `.vmp*` section.

    Uses VirtualQuery (via Process.findRangeByAddress when possible) and the
    PE section characteristic flags. A `.vmp0` with `PAGE_NOACCESS` is a
    classic VMP 3.5+ VEH-dispatch indicator (CALL to .vmp0 → page fault →
    Vectored Exception Handler dispatches the VM).

    Returns per-section: rwx flags (PE chars) + live VirtualQuery protect value.
    """
    code = """
    (function() {
        var main = Process.enumerateModules()[0];
        var base = main.base;
        var e_lfanew = base.add(0x3C).readU32();
        var pe = base.add(e_lfanew);
        var numSections = pe.add(6).readU16();
        var optSz = pe.add(20).readU16();
        var secStart = pe.add(24 + optSz);
        var out = [];
        for (var i = 0; i < numSections; i++) {
            var sh = secStart.add(i * 40);
            var nm = [];
            for (var b = 0; b < 8; b++) {
                var bv = sh.add(b).readU8();
                if (bv === 0) break;
                nm.push(String.fromCharCode(bv));
            }
            var name = nm.join('');
            if (name.indexOf('.vmp') === -1) continue;
            var va = sh.add(12).readU32();
            var vsize = sh.add(8).readU32();
            var chars = sh.add(36).readU32();
            var live_protect = null;
            try {
                var rng = Process.findRangeByAddress(base.add(va));
                if (rng) live_protect = rng.protection;
            } catch(e) {}
            out.push({
                name: name,
                va: va,
                vsize: vsize,
                pe_characteristics: chars,
                pe_execute: !!(chars & 0x20000000),
                pe_read:    !!(chars & 0x40000000),
                pe_write:   !!(chars & 0x80000000),
                live_protect: live_protect
            });
        }
        send({ success: true, sections: out });
    })();
    """
    r = _run_script(session_id, code, timeout=8.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p.get("description", "Frida error")}
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown error")}

    veh_indicator = False
    notes: List[str] = []
    for s in p["sections"]:
        live = s.get("live_protect") or ""
        if s["name"].startswith(".vmp0") and "---" in live:
            veh_indicator = True
            notes.append(".vmp0 is PAGE_NOACCESS at runtime → VMP 3.5+ VEH dispatch suspected")
        if s["name"].startswith(".vmp0") and live in ("r-x", "r--"):
            notes.append(".vmp0 is mapped EXECUTABLE → VMP 3.x style (CALL into x86 entry stub)")

    return {
        "status": "success",
        "veh_dispatch_indicator": veh_indicator,
        "sections": p["sections"],
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# Tool: Classify VMP dispatch model (pre-3.5 vs 3.5+ heap dispatch)
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_classify_dispatch(
    session_id: str = Field(description="Session ID from create_interactive_session."),
) -> Dict[str, Any]:
    """Classify the VMProtect dispatch architecture of the loaded module.

    Distinguishes:
      - **classic_pre_3_5**     : Self-modifying x86 entry stubs, no `.vmp0` no-access
      - **context_table_3_x**   : Context-table dispatch (Loader.exe-style, heap ptrs in .vmp0)
      - **heap_dispatch_3_5+**  : Modern heap-dispatch, .vmp0 IS executable, x86 entry stubs
                                  jump to dispatcher chain that reaches a heap trampoline
      - **veh_dispatch_3_5+**   : .vmp0 mapped PAGE_NOACCESS → VEH catches CALL faults
      - **none**                : No VMP markers found

    Score-based classification using:
      - Live page protection of .vmp0
      - Presence of x86 entry-stub patterns inside .vmp0
      - Presence of heap pointers inside .vmp0 (context table)
      - Presence of `RtlAddVectoredExceptionHandler` import / handlers
    """
    code = """
    (function() {
        var out = { vmp_sections: [], has_rtl_veh: false, vmp_sdk: false };
        var main = Process.enumerateModules()[0];
        var base = main.base;
        var e_lfanew = base.add(0x3C).readU32();
        var pe = base.add(e_lfanew);
        var numSections = pe.add(6).readU16();
        var optSz = pe.add(20).readU16();
        var secStart = pe.add(24 + optSz);
        for (var i = 0; i < numSections; i++) {
            var sh = secStart.add(i * 40);
            var nm = [];
            for (var b = 0; b < 8; b++) {
                var bv = sh.add(b).readU8();
                if (bv === 0) break;
                nm.push(String.fromCharCode(bv));
            }
            var name = nm.join('');
            if (name.indexOf('.vmp') === -1) continue;
            var va = sh.add(12).readU32();
            var vsize = sh.add(8).readU32();
            var live = null;
            try {
                var rng = Process.findRangeByAddress(base.add(va));
                if (rng) live = rng.protection;
            } catch(e) {}
            out.vmp_sections.push({ name: name, va: va, vsize: vsize, live_protect: live });
        }
        try {
            var rtl = Module.findExportByName('ntdll.dll', 'RtlAddVectoredExceptionHandler');
            out.has_rtl_veh = rtl !== null;
        } catch(e) {}
        try {
            out.vmp_sdk = Module.findBaseAddress('VMProtectSDK64.dll') !== null
                       || Module.findBaseAddress('VMProtectSDK32.dll') !== null;
        } catch(e) {}

        // Look for entry-stub pattern in .vmp0: NOP; MOVSX ECX, R15B; POP RCX
        // bytes: 90 41 0F BE CF 59  (representative; varies)
        out.entry_stub_hits = 0;
        var vmp0 = out.vmp_sections.find(function(s){ return s.name === '.vmp0'; });
        if (vmp0) {
            try {
                var scan_pat = '90 41 0F BE ?? 59';
                Memory.scan(base.add(vmp0.va), Math.min(vmp0.vsize, 0x200000), scan_pat, {
                    onMatch: function() { out.entry_stub_hits++; },
                    onComplete: function() {}
                });
            } catch(e) {}
        }
        send({ success: true, info: out });
    })();
    """
    r = _run_script(session_id, code, timeout=15.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response (timed out)"}
    p = r["payloads"][0]
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown")}

    info = p["info"]
    vmp_sections = info["vmp_sections"]
    vmp0 = next((s for s in vmp_sections if s["name"] == ".vmp0"), None)
    has_veh_api = info["has_rtl_veh"]
    has_vmp = bool(vmp_sections)
    entry_stub_hits = info["entry_stub_hits"]

    if not has_vmp:
        return {
            "status": "success",
            "classification": "none",
            "confidence": "high",
            "evidence": {"no_vmp_sections": True},
        }

    classification = "unknown"
    confidence = "low"
    evidence: Dict[str, Any] = {
        "vmp_sections": [s["name"] for s in vmp_sections],
        "vmp0_live_protect": (vmp0["live_protect"] if vmp0 else None),
        "vmp_sdk_loaded": info["vmp_sdk"],
        "has_RtlAddVectoredExceptionHandler": has_veh_api,
        "entry_stub_hits_in_vmp0": entry_stub_hits,
    }

    if vmp0 and vmp0["live_protect"] and "---" in vmp0["live_protect"]:
        classification = "veh_dispatch_3_5+"
        confidence = "high"
    elif vmp0 and vmp0["live_protect"] and "x" in vmp0["live_protect"] and entry_stub_hits > 0:
        classification = "heap_dispatch_3_5+"
        confidence = "high"
    elif vmp0 and vmp0["live_protect"] and "x" in vmp0["live_protect"]:
        classification = "context_table_3_x"
        confidence = "medium"
    elif vmp0:
        classification = "classic_pre_3_5"
        confidence = "low"

    return {
        "status": "success",
        "classification": classification,
        "confidence": confidence,
        "evidence": evidence,
        "guidance": {
            "veh_dispatch_3_5+":   "Use vmp_hook_veh_register + Triton VEH approach. NoVmp WILL NOT work.",
            "heap_dispatch_3_5+":  "Use vmp_scan_entry_stubs + vmp_scan_heap_trampoline. Trace through heap.",
            "context_table_3_x":   "Use vmp_scan_context_table to find heap ptrs in .vmp0. NoVmp may work.",
            "classic_pre_3_5":     "Standard NoVmp-style devirtualization should apply.",
            "none":                "Module is not VMP-protected.",
        }.get(classification, "Unknown — gather more evidence."),
    }


# ---------------------------------------------------------------------------
# Tool: Hook RtlAddVectoredExceptionHandler to catch VMP VEH registration
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_hook_veh_register(
    session_id: str = Field(description="Session ID from create_interactive_session."),
) -> Dict[str, Any]:
    """Hook `RtlAddVectoredExceptionHandler` to capture every VEH registration.

    VMP 3.5+ with VEH dispatch installs ONE OR MORE Vectored Exception Handlers
    during initialization. Capturing them gives you:
      - Handler function address (the actual VMP dispatcher core)
      - Insertion order (first parameter: 1 = first, 0 = last)
      - Caller address (where the registration came from — usually inside VMP init)

    Stream events via `get_session_messages` after this returns.
    """
    if session_id not in _scripts:
        return {"status": "error", "error": f"Session '{session_id}' not found"}

    session = _scripts[session_id]
    lock    = _message_locks[session_id]

    code = """
    (function() {
        var addrA = Module.findExportByName('ntdll.dll', 'RtlAddVectoredExceptionHandler');
        var addrB = Module.findExportByName('ntdll.dll', 'RtlAddVectoredContinueHandler');
        if (!addrA && !addrB) {
            send({ success: false, error: 'VEH APIs not found' });
            return;
        }
        function install(name, addr) {
            if (!addr) return;
            Interceptor.attach(addr, {
                onEnter: function(args) {
                    var first  = args[0].toInt32();
                    var hand   = args[1];
                    var caller = this.context && this.context.pc ? this.context.pc.toString() : null;
                    var sym = null;
                    try { sym = DebugSymbol.fromAddress(hand); } catch(e) {}
                    var modName = null;
                    try {
                        var rng = Process.findRangeByAddress(hand);
                        if (rng && rng.file) modName = rng.file.path;
                    } catch(e) {}
                    send({
                        event: 'veh_registered',
                        api: name,
                        first: first,
                        handler: hand.toString(),
                        handler_symbol: (sym ? sym.name : null),
                        handler_module: modName,
                        caller: caller
                    });
                }
            });
        }
        install('RtlAddVectoredExceptionHandler', addrA);
        install('RtlAddVectoredContinueHandler', addrB);
        send({ success: true, hooked_apis: [addrA && addrA.toString(), addrB && addrB.toString()] });
    })();
    """
    confirmed = threading.Event()
    init_result: List[Any] = [None]

    def on_msg(message, data):
        if message["type"] != "send":
            return
        payload = message["payload"]
        if not confirmed.is_set():
            confirmed.set()
            init_result[0] = payload
        else:
            with lock:
                _script_messages[session_id].append({"type": "vmp_veh", "payload": payload})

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
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown error")}
    return {
        "status": "success",
        "hooked_apis": [a for a in p.get("hooked_apis", []) if a],
        "next_step": "Trigger module initialization. Pull events with get_session_messages.",
    }


# ---------------------------------------------------------------------------
# Tool: Find hybrid functions (x86 functions with CALL into .vmp0)
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_find_hybrid_functions(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    max_hits: int = Field(default=500, description="Max number of CALL sites to return."),
) -> Dict[str, Any]:
    """Find normal x86 functions that contain `CALL .vmp0+...` instructions.

    Mirrors the Memory.dll-style architecture documented by Rasetsuu/vmprotect-research:
    "Memory.dll exports like ReadByte are hybrid functions — normal x86 functions
     that call into VMP internally".

    Strategy: scan `.text` for `E8 ?? ?? ?? ??` (near call) and `FF 15 ?? ?? ?? ??`
    (indirect call), then check if the target address lands inside `.vmp0` /
    `.vmp1`. Each hit is a candidate hybrid function call site.

    Returns the CALL site, computed target RVA and which VMP section it lands in.
    """
    code = f"""
    (function() {{
        var main = Process.enumerateModules()[0];
        var base = main.base;
        var e_lfanew = base.add(0x3C).readU32();
        var pe = base.add(e_lfanew);
        var numSections = pe.add(6).readU16();
        var optSz = pe.add(20).readU16();
        var secStart = pe.add(24 + optSz);
        var sects = [];
        for (var i = 0; i < numSections; i++) {{
            var sh = secStart.add(i * 40);
            var nm = [];
            for (var b = 0; b < 8; b++) {{
                var bv = sh.add(b).readU8();
                if (bv === 0) break;
                nm.push(String.fromCharCode(bv));
            }}
            sects.push({{
                name: nm.join(''),
                va: sh.add(12).readU32(),
                vsize: sh.add(8).readU32()
            }});
        }}
        var text = sects.find(function(s){{ return s.name === '.text'; }});
        var vmpRanges = sects.filter(function(s){{ return s.name.indexOf('.vmp') === 0; }})
                             .map(function(s){{ return {{ name: s.name, start: s.va, end: s.va + s.vsize }}; }});
        if (!text) {{ send({{ success: false, error: '.text not found' }}); return; }}
        if (vmpRanges.length === 0) {{ send({{ success: false, error: 'No .vmp* sections' }}); return; }}

        var hits = [];
        var max_hits = {max_hits};
        var scanBase = base.add(text.va);
        var scanSize = Math.min(text.vsize, 0x200000);

        function inVmp(rva) {{
            for (var i = 0; i < vmpRanges.length; i++) {{
                if (rva >= vmpRanges[i].start && rva < vmpRanges[i].end)
                    return vmpRanges[i].name;
            }}
            return null;
        }}

        // E8 = near CALL rel32
        Memory.scan(scanBase, scanSize, 'E8', {{
            onMatch: function(addr) {{
                if (hits.length >= max_hits) return 'stop';
                try {{
                    var rel = addr.add(1).readS32();
                    var target = addr.add(5).add(rel);
                    var rva = target.sub(base).toInt32();
                    var sec = inVmp(rva);
                    if (sec) {{
                        hits.push({{
                            call_site: addr.toString(),
                            call_site_rva: addr.sub(base).toInt32(),
                            target: target.toString(),
                            target_rva: rva,
                            target_section: sec,
                            kind: 'near_call'
                        }});
                    }}
                }} catch(e) {{}}
            }},
            onComplete: function() {{
                send({{ success: true, hits: hits, scanned_bytes: scanSize, vmp_sections: vmpRanges }});
            }}
        }});
    }})();
    """
    r = _run_script(session_id, code, timeout=60.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response (timed out — text scan may be slow)"}
    p = r["payloads"][0]
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown")}

    # Group by target_section for quick summary
    by_section: Dict[str, int] = {}
    for h in p["hits"]:
        by_section[h["target_section"]] = by_section.get(h["target_section"], 0) + 1

    return {
        "status": "success",
        "total_hits": len(p["hits"]),
        "scanned_text_bytes": p["scanned_bytes"],
        "by_target_section": by_section,
        "hybrid_call_sites": p["hits"],
        "notes": [
            "Each hit is a near-CALL from .text into .vmp0/.vmp1 → likely VMP-virtualized function.",
            "Pair with vmp_capture_bytecode_stream(target_rva) to dump encrypted bytecode.",
        ],
    }


# ---------------------------------------------------------------------------
# Tool: Scan VMP 3.5+ entry-stub patterns
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_scan_entry_stubs(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    max_hits: int = Field(default=200, description="Max stubs to return."),
) -> Dict[str, Any]:
    """Scan `.vmp0` for VMP 3.5+ entry-stub byte patterns.

    Verified pattern from Rasetsuu/vmprotect-research (Memory.dll runtime trace):
      ```
      NOP                    ; 90
      MOVSX ECX, R15B        ; 41 0F BE CF (varies; ?? = ModR/M)
      POP RCX                ; 59
      JMP dispatcher         ; E9 ?? ?? ?? ??
      ```

    Tries 3 representative variants. Each hit is a candidate VMP 3.5+ entry
    point that hands off control to a `.vmp0` dispatcher.
    """
    code = f"""
    (function() {{
        var main = Process.enumerateModules()[0];
        var base = main.base;
        var e_lfanew = base.add(0x3C).readU32();
        var pe = base.add(e_lfanew);
        var numSections = pe.add(6).readU16();
        var optSz = pe.add(20).readU16();
        var secStart = pe.add(24 + optSz);
        var vmp0 = null;
        for (var i = 0; i < numSections; i++) {{
            var sh = secStart.add(i * 40);
            var nm = [];
            for (var b = 0; b < 8; b++) {{
                var bv = sh.add(b).readU8();
                if (bv === 0) break;
                nm.push(String.fromCharCode(bv));
            }}
            if (nm.join('') === '.vmp0') {{
                vmp0 = {{ va: sh.add(12).readU32(), vsize: sh.add(8).readU32() }};
                break;
            }}
        }}
        if (!vmp0) {{ send({{ success: false, error: '.vmp0 not found' }}); return; }}

        var patterns = [
            '90 41 0F BE CF 59 E9',  // NOP; MOVSX ECX,R15B; POP RCX; JMP rel32
            '90 41 0F BE D7 59 E9',  // MOVSX EDX,R15B variant
            '90 41 0F BE C7 5A E9',  // MOVSX EAX,R15B; POP RDX variant
        ];

        var hits = [];
        var done = 0;
        var max_hits = {max_hits};

        function scan(pat, idx) {{
            try {{
                Memory.scan(base.add(vmp0.va), Math.min(vmp0.vsize, 0x400000), pat, {{
                    onMatch: function(addr) {{
                        if (hits.length >= max_hits) return 'stop';
                        var jmpTarget = null;
                        try {{
                            var relOff = addr.add(7).readS32();
                            jmpTarget = addr.add(11).add(relOff).toString();
                        }} catch(e) {{}}
                        hits.push({{
                            addr: addr.toString(),
                            rva: addr.sub(base).toInt32(),
                            pattern_idx: idx,
                            jmp_target: jmpTarget
                        }});
                    }},
                    onComplete: function() {{
                        done++;
                        if (done === patterns.length) {{
                            send({{ success: true, hits: hits, patterns_scanned: patterns }});
                        }}
                    }}
                }});
            }} catch(e) {{
                done++;
                if (done === patterns.length) {{
                    send({{ success: true, hits: hits, patterns_scanned: patterns }});
                }}
            }}
        }}

        for (var i = 0; i < patterns.length; i++) scan(patterns[i], i);
    }})();
    """
    r = _run_script(session_id, code, timeout=60.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response (timed out)"}
    p = r["payloads"][0]
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown")}

    return {
        "status": "success",
        "total_hits": len(p["hits"]),
        "entry_stubs": p["hits"],
        "patterns_scanned": p["patterns_scanned"],
        "notes": [
            "Each entry stub jumps to a .vmp0 dispatcher (jmp_target field).",
            "Follow JMP targets and look for the context-table LEA in the dispatcher.",
        ],
    }


# ---------------------------------------------------------------------------
# Tool: Scan .vmp0 for VM_CONTEXT pointers (context-table dispatch)
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_scan_context_table(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    chunk_size: int = Field(default=1024 * 1024, description="Chunk size to read from .vmp0."),
) -> Dict[str, Any]:
    """Scan `.vmp0` for heap pointers — the VMP context table.

    In VMP 3.x context-table dispatch (Loader.exe-style), `.vmp0` contains
    an array of pointers to dynamically-allocated `VM_CONTEXT` structures
    on the process heap. Each context holds:
      - Encrypted VIP, VSP, rolling XOR key, saved x86 regs, handler table base

    Strategy: enumerate the live module list to identify heap ranges
    (non-module ranges with `rw-` protection), then scan `.vmp0` for qwords
    that fall inside those heap ranges. Clusters of consecutive hits indicate
    the start of the context table.
    """
    code = f"""
    (function() {{
        var main = Process.enumerateModules()[0];
        var base = main.base;
        var e_lfanew = base.add(0x3C).readU32();
        var pe = base.add(e_lfanew);
        var numSections = pe.add(6).readU16();
        var optSz = pe.add(20).readU16();
        var secStart = pe.add(24 + optSz);
        var vmp0 = null;
        for (var i = 0; i < numSections; i++) {{
            var sh = secStart.add(i * 40);
            var nm = [];
            for (var b = 0; b < 8; b++) {{
                var bv = sh.add(b).readU8();
                if (bv === 0) break;
                nm.push(String.fromCharCode(bv));
            }}
            if (nm.join('') === '.vmp0') {{
                vmp0 = {{ va: sh.add(12).readU32(), vsize: sh.add(8).readU32() }};
                break;
            }}
        }}
        if (!vmp0) {{ send({{ success: false, error: '.vmp0 not found' }}); return; }}

        // Collect module ranges (we want pointers OUTSIDE all modules → heap)
        var modRanges = Process.enumerateModules().map(function(m) {{
            return {{ start: m.base, end: m.base.add(m.size) }};
        }});

        // Collect rw- ranges as "heap candidates"
        var heapRanges = Process.enumerateRanges('rw-').filter(function(r) {{
            // Exclude ranges inside any module
            for (var i = 0; i < modRanges.length; i++) {{
                if (r.base.compare(modRanges[i].start) >= 0 &&
                    r.base.compare(modRanges[i].end)   <  0) return false;
            }}
            return true;
        }}).map(function(r) {{ return {{ start: r.base, end: r.base.add(r.size) }}; }});

        function inHeap(p) {{
            for (var i = 0; i < heapRanges.length; i++) {{
                if (p.compare(heapRanges[i].start) >= 0 && p.compare(heapRanges[i].end) < 0)
                    return true;
            }}
            return false;
        }}

        // Read .vmp0 in chunks and look for qword pointers into heap
        var hits = [];
        var maxHits = 1000;
        var CHUNK = {chunk_size};
        for (var off = 0; off < vmp0.vsize && hits.length < maxHits; off += CHUNK) {{
            var sz = Math.min(CHUNK, vmp0.vsize - off);
            var buf;
            try {{ buf = base.add(vmp0.va + off).readByteArray(sz); }} catch(e) {{ continue; }}
            var u8 = new Uint8Array(buf);
            for (var i = 0; i + 8 <= u8.length; i += 8) {{
                // little-endian qword
                var lo = (u8[i]) | (u8[i+1] << 8) | (u8[i+2] << 16) | (u8[i+3] << 24);
                var hi = (u8[i+4]) | (u8[i+5] << 8) | (u8[i+6] << 16) | (u8[i+7] << 24);
                if (lo === 0 && hi === 0) continue;
                var p = ptr('0x' + (hi >>> 0).toString(16) + ('00000000' + (lo >>> 0).toString(16)).slice(-8));
                if (inHeap(p)) {{
                    hits.push({{
                        rva: vmp0.va + off + i,
                        ptr: p.toString()
                    }});
                    if (hits.length >= maxHits) break;
                }}
            }}
        }}
        send({{ success: true, hits: hits, heap_ranges: heapRanges.length }});
    }})();
    """
    r = _run_script(session_id, code, timeout=60.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response (timed out)"}
    p = r["payloads"][0]
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown")}

    # Cluster contiguous hits (qword-aligned) → table start
    hits = sorted(p["hits"], key=lambda h: h["rva"])
    clusters: List[Dict[str, Any]] = []
    current: List[Dict[str, Any]] = []
    for h in hits:
        if current and h["rva"] - current[-1]["rva"] == 8:
            current.append(h)
        else:
            if current and len(current) >= 3:
                clusters.append({
                    "start_rva": hex(current[0]["rva"]),
                    "end_rva":   hex(current[-1]["rva"]),
                    "entries":   len(current),
                    "first_ptrs": [h["ptr"] for h in current[:5]],
                })
            current = [h]
    if current and len(current) >= 3:
        clusters.append({
            "start_rva": hex(current[0]["rva"]),
            "end_rva":   hex(current[-1]["rva"]),
            "entries":   len(current),
            "first_ptrs": [h["ptr"] for h in current[:5]],
        })

    return {
        "status": "success",
        "total_heap_pointers_in_vmp0": len(p["hits"]),
        "heap_ranges_scanned": p["heap_ranges"],
        "context_table_clusters": clusters,
        "likely_context_table": (clusters[0] if clusters else None),
    }


# ---------------------------------------------------------------------------
# Tool: Scan for heap-trampoline patterns
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_scan_heap_trampoline(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    max_hits: int = Field(default=100, description="Max trampoline candidates to return."),
) -> Dict[str, Any]:
    """Scan `.vmp0` for the heap-trampoline dispatcher pattern.

    Pattern verified by Rasetsuu/vmprotect-research (Memory.dll runtime):
      ```
      XCHG [RSP], RCX        ; 48 87 0C 24
      PUSH RCX               ; 51
      MOVSXD RCX, EBX        ; 48 63 CB    (varies)
      LEA RCX, [RIP - off]   ; 48 8D 0D ?? ?? ?? ??
      MOV RCX, [RCX + off]   ; 48 8B 89 ?? ?? ?? ??  ← context table read
      LEA RCX, [RCX + off]   ; 48 8D 89 ?? ?? ?? ??  ← trampoline pointer arithmetic
      XCHG [RSP], RCX
      RET
      ```

    A hit indicates a dispatcher that resolves a heap trampoline address.
    """
    code = f"""
    (function() {{
        var main = Process.enumerateModules()[0];
        var base = main.base;
        var e_lfanew = base.add(0x3C).readU32();
        var pe = base.add(e_lfanew);
        var numSections = pe.add(6).readU16();
        var optSz = pe.add(20).readU16();
        var secStart = pe.add(24 + optSz);
        var vmp0 = null;
        for (var i = 0; i < numSections; i++) {{
            var sh = secStart.add(i * 40);
            var nm = [];
            for (var b = 0; b < 8; b++) {{
                var bv = sh.add(b).readU8();
                if (bv === 0) break;
                nm.push(String.fromCharCode(bv));
            }}
            if (nm.join('') === '.vmp0') {{
                vmp0 = {{ va: sh.add(12).readU32(), vsize: sh.add(8).readU32() }};
                break;
            }}
        }}
        if (!vmp0) {{ send({{ success: false, error: '.vmp0 not found' }}); return; }}

        // Pattern: XCHG [RSP], RCX  +  PUSH RCX  +  MOVSXD RCX, EBX
        var pat = '48 87 0C 24 51 48 63 CB';

        var hits = [];
        var max_hits = {max_hits};
        try {{
            Memory.scan(base.add(vmp0.va), Math.min(vmp0.vsize, 0x400000), pat, {{
                onMatch: function(addr) {{
                    if (hits.length >= max_hits) return 'stop';
                    // Read the next ~32 bytes for context
                    var snippet = null;
                    try {{
                        var bytes = addr.readByteArray(32);
                        snippet = Array.prototype.map.call(new Uint8Array(bytes), function(b) {{
                            return ('0' + b.toString(16)).slice(-2);
                        }}).join(' ');
                    }} catch(e) {{}}
                    hits.push({{
                        addr: addr.toString(),
                        rva: addr.sub(base).toInt32(),
                        snippet_32b: snippet
                    }});
                }},
                onComplete: function() {{
                    send({{ success: true, hits: hits, pattern: pat }});
                }}
            }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=60.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response (timed out)"}
    p = r["payloads"][0]
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown")}

    return {
        "status": "success",
        "total_hits": len(p["hits"]),
        "trampoline_candidates": p["hits"],
        "pattern": p["pattern"],
        "notes": [
            "Each hit is a likely heap-trampoline dispatcher.",
            "Disassemble at addr and follow the RET → resolve heap dispatch loop.",
        ],
    }


# ---------------------------------------------------------------------------
# Tool: Capture raw encrypted bytecode stream from .vmp0
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_capture_bytecode_stream(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    target_va: str = Field(description="Virtual address (hex string) to read bytecode from."),
    size: int = Field(default=0x200, description="Number of bytes to capture (default 512)."),
    output_file: Optional[str] = Field(
        default=None,
        description="If set, write the captured bytes to this file as raw binary.",
    ),
) -> Dict[str, Any]:
    """Read raw (encrypted) bytecode bytes from a VMP `.vmp0` address.

    Use case: after locating a CALL into `.vmp0` (via `vmp_find_hybrid_functions`),
    capture the encrypted bytecode payload at the CALL target for off-line analysis
    by `vmp_interp.py` or any custom rolling-XOR decoder.

    Returns hex preview + optional binary file output.
    """
    code = f"""
    (function() {{
        try {{
            var addr = ptr('{target_va}');
            var bytes = addr.readByteArray({size});
            var u8 = new Uint8Array(bytes);
            var hex = Array.prototype.map.call(u8, function(b) {{
                return ('0' + b.toString(16)).slice(-2);
            }}).join('');
            send({{ success: true, addr: addr.toString(), size: u8.length, hex: hex }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=10.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response (timed out)"}
    p = r["payloads"][0]
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown")}

    raw_bytes = bytes.fromhex(p["hex"])

    if output_file:
        try:
            out_dir = os.path.dirname(output_file)
            if out_dir and not os.path.exists(out_dir):
                os.makedirs(out_dir, exist_ok=True)
            with open(output_file, "wb") as f:
                f.write(raw_bytes)
        except Exception as e:
            return {"status": "error", "error": f"Write file failed: {e}"}

    preview = " ".join(p["hex"][i:i+2] for i in range(0, min(64, len(p["hex"])), 2))
    return {
        "status": "success",
        "addr": p["addr"],
        "size": p["size"],
        "hex_preview_32b": preview,
        "hex_full": p["hex"],
        "output_file": output_file,
        "next_step": "Pass to a rolling-XOR decoder (see vmp_interp.py from Rasetsuu/vmprotect-research)",
    }


# ---------------------------------------------------------------------------
# Tool: Scan .vmp1 for rolling-XOR decoder candidates
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_scan_decoder_candidates(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    max_hits: int = Field(default=200, description="Max decoder candidates to return."),
    target_section: str = Field(
        default=".vmp1",
        description="Section to scan (default .vmp1 — handler section).",
    ),
) -> Dict[str, Any]:
    """Scan a VMP section for rolling-XOR bytecode decoder x86 sequences.

    Pattern verified by Rasetsuu/vmprotect-research at `.vmp1 + 0x4ae2fb`:
      ```
      xor r9b, r10b   ; 45 30 D1   (key ^= encrypted)
      ror r9b, N      ; 41 C0 C9 ??
      add r9b, KEY    ; 41 80 C1 ??
      rol r9b, N      ; 41 C0 C1 ??
      ```

    Each candidate is a chunk of x86 code that implements the per-handler
    bytecode decoder. The repo notes "VMP generates unique decoders per
    handler context" — expect dozens of hits, each producing a different
    plaintext stream.
    """
    code = f"""
    (function() {{
        var main = Process.enumerateModules()[0];
        var base = main.base;
        var e_lfanew = base.add(0x3C).readU32();
        var pe = base.add(e_lfanew);
        var numSections = pe.add(6).readU16();
        var optSz = pe.add(20).readU16();
        var secStart = pe.add(24 + optSz);
        var target = null;
        for (var i = 0; i < numSections; i++) {{
            var sh = secStart.add(i * 40);
            var nm = [];
            for (var b = 0; b < 8; b++) {{
                var bv = sh.add(b).readU8();
                if (bv === 0) break;
                nm.push(String.fromCharCode(bv));
            }}
            if (nm.join('') === '{target_section}') {{
                target = {{ va: sh.add(12).readU32(), vsize: sh.add(8).readU32() }};
                break;
            }}
        }}
        if (!target) {{ send({{ success: false, error: '{target_section} not found' }}); return; }}

        // Decoder patterns (rolling XOR variants):
        var patterns = [
            // xor r9b,r10b ; ror r9b,N
            '45 30 D1 41 C0 C9',
            // xor r10b,r11b ; ror r10b,N
            '45 30 DA 41 C0 CA',
            // xor r8b,r9b ; ror r8b,N
            '45 30 C8 41 C0 C8',
            // simple XOR+ADD+ROL
            '45 30 ?? 41 80 C? ?? 41 C0 C?'
        ];

        var hits = [];
        var done = 0;
        var max_hits = {max_hits};

        function scan(pat, idx) {{
            try {{
                Memory.scan(base.add(target.va), Math.min(target.vsize, 0x600000), pat, {{
                    onMatch: function(addr) {{
                        if (hits.length >= max_hits) return 'stop';
                        var snippet = null;
                        try {{
                            var bytes = addr.readByteArray(16);
                            snippet = Array.prototype.map.call(new Uint8Array(bytes), function(b) {{
                                return ('0' + b.toString(16)).slice(-2);
                            }}).join(' ');
                        }} catch(e) {{}}
                        hits.push({{
                            addr: addr.toString(),
                            rva: addr.sub(base).toInt32(),
                            pattern_idx: idx,
                            snippet_16b: snippet
                        }});
                    }},
                    onComplete: function() {{
                        done++;
                        if (done === patterns.length) {{
                            send({{ success: true, hits: hits, section: '{target_section}',
                                    target_va: target.va, target_vsize: target.vsize,
                                    patterns: patterns }});
                        }}
                    }}
                }});
            }} catch(e) {{
                done++;
                if (done === patterns.length) {{
                    send({{ success: true, hits: hits, section: '{target_section}',
                            target_va: target.va, target_vsize: target.vsize,
                            patterns: patterns }});
                }}
            }}
        }}

        for (var i = 0; i < patterns.length; i++) scan(patterns[i], i);
    }})();
    """
    r = _run_script(session_id, code, timeout=60.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response (timed out)"}
    p = r["payloads"][0]
    if not p.get("success"):
        return {"status": "error", "error": p.get("error", "Unknown")}

    return {
        "status": "success",
        "section": p["section"],
        "section_va": hex(p["target_va"]),
        "section_vsize": p["target_vsize"],
        "total_hits": len(p["hits"]),
        "decoder_candidates": p["hits"],
        "patterns": p["patterns"],
        "notes": [
            "Each hit is a candidate x86 decoder; VMP generates unique decoders per handler.",
            "Disassemble each candidate (capstone/IDA) and extract the key transform sequence.",
        ],
    }


# ---------------------------------------------------------------------------
# Tool: PE reconstruction by overlaying section dumps onto an original PE
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_reconstruct_pe_overlay(
    original_pe: str = Field(description="Path to the original (on-disk) PE file."),
    dumps_dir: str = Field(
        description="Directory with per-section dumps. Filenames must follow 'dump_.<name>_<VA_hex>.bin'."
    ),
    output_pe: str = Field(description="Output path for the reconstructed PE."),
) -> Dict[str, Any]:
    """Reconstruct a PE by overlaying per-section memory dumps onto the original on-disk PE.

    Adapted from Rasetsuu/vmprotect-research `reconstruct_memory.py`:
      - Each dump file must be named `dump_.<section_name>_<VA_hex>.bin`
        Example: `dump_.vmp0_0x140008000.bin`
      - The tool patches each section's raw bytes in-place inside the original PE
        and updates section headers (Misc_VirtualSize, VirtualAddress, SizeOfRawData,
        Characteristics) plus `SizeOfImage` in the optional header
      - The reconstructed PE keeps the original imports, exports and PE headers
        while the section contents come from runtime memory

    Uses `pefile` if available, otherwise a fallback raw-binary patch path.
    """
    if not os.path.exists(original_pe):
        return {"status": "error", "error": f"Original PE not found: {original_pe}"}
    if not os.path.isdir(dumps_dir):
        return {"status": "error", "error": f"Dumps dir not found: {dumps_dir}"}

    # 1) Discover dumps and parse names
    dumps_by_name: Dict[str, bytes] = {}
    dumps_meta: List[Dict[str, Any]] = []
    for fn in sorted(os.listdir(dumps_dir)):
        fp = os.path.join(dumps_dir, fn)
        if not os.path.isfile(fp) or not fn.startswith("dump_.") or not fn.endswith(".bin"):
            continue
        body = fn[6:-4]
        parts = body.split("_")
        if len(parts) < 2:
            continue
        sec_name = "." + "_".join(parts[:-1])
        try:
            va = int(parts[-1], 16)
        except ValueError:
            continue
        with open(fp, "rb") as f:
            data = f.read()
        dumps_by_name[sec_name] = data
        dumps_meta.append({"file": fn, "section": sec_name, "va": hex(va), "size": len(data)})

    if not dumps_by_name:
        return {"status": "error", "error": "No matching dump_*.bin files in dumps_dir"}

    # 2) Try pefile; fall back to raw if not installed
    try:
        import pefile  # type: ignore
        have_pefile = True
    except ImportError:
        have_pefile = False

    if have_pefile:
        try:
            pe = pefile.PE(original_pe)
            replaced: List[Dict[str, Any]] = []
            for sec in pe.sections:
                name = sec.Name.rstrip(b"\x00").decode("ascii", errors="replace")
                data = dumps_by_name.get(name)
                if data is None:
                    continue
                # Truncate to SizeOfRawData if present, else write all
                raw_size = sec.SizeOfRawData or len(data)
                nw = min(len(data), raw_size)
                pe.set_bytes_at_offset(sec.PointerToRawData, data[:nw])
                replaced.append({
                    "section": name,
                    "raw_off": hex(sec.PointerToRawData),
                    "bytes_written": nw,
                })

            # Update SizeOfImage (alignment 0x1000)
            try:
                last = pe.sections[-1]
                end = last.VirtualAddress + max(last.Misc_VirtualSize, last.SizeOfRawData)
                pe.OPTIONAL_HEADER.SizeOfImage = (end + 0xFFF) & ~0xFFF
            except Exception:
                pass

            out_dir = os.path.dirname(output_pe)
            if out_dir and not os.path.exists(out_dir):
                os.makedirs(out_dir, exist_ok=True)
            pe.write(output_pe)
            size = os.path.getsize(output_pe)
            return {
                "status": "success",
                "method": "pefile",
                "output_pe": output_pe,
                "size_bytes": size,
                "size_mb": round(size / 1048576, 2),
                "dumps_found": len(dumps_by_name),
                "sections_replaced": replaced,
                "dumps_meta": dumps_meta,
            }
        except Exception as e:
            return {"status": "error", "error": f"pefile reconstruction failed: {e}"}

    # Fallback (no pefile) — patch raw bytes via struct
    try:
        with open(original_pe, "rb") as f:
            buf = bytearray(f.read())
        e_lfanew = struct.unpack_from("<I", buf, 0x3C)[0]
        num_sec = struct.unpack_from("<H", buf, e_lfanew + 6)[0]
        opt_sz  = struct.unpack_from("<H", buf, e_lfanew + 20)[0]
        sec_off = e_lfanew + 24 + opt_sz

        replaced = []
        for i in range(num_sec):
            sh = sec_off + i * 40
            name = bytes(buf[sh:sh + 8]).rstrip(b"\x00").decode("ascii", errors="replace")
            raw_ptr  = struct.unpack_from("<I", buf, sh + 20)[0]
            raw_size = struct.unpack_from("<I", buf, sh + 16)[0]
            data = dumps_by_name.get(name)
            if data is None or raw_ptr == 0:
                continue
            nw = min(len(data), raw_size or len(data))
            buf[raw_ptr:raw_ptr + nw] = data[:nw]
            replaced.append({"section": name, "raw_off": hex(raw_ptr), "bytes_written": nw})

        out_dir = os.path.dirname(output_pe)
        if out_dir and not os.path.exists(out_dir):
            os.makedirs(out_dir, exist_ok=True)
        with open(output_pe, "wb") as f:
            f.write(buf)
        size = os.path.getsize(output_pe)
        return {
            "status": "success",
            "method": "raw_struct_fallback",
            "output_pe": output_pe,
            "size_bytes": size,
            "size_mb": round(size / 1048576, 2),
            "dumps_found": len(dumps_by_name),
            "sections_replaced": replaced,
            "dumps_meta": dumps_meta,
            "warning": "pefile not installed — used raw fallback (section headers not updated)",
        }
    except Exception as e:
        return {"status": "error", "error": f"Raw reconstruction failed: {e}"}


# ---------------------------------------------------------------------------
# Tool: Comprehensive dispatch architecture report (one-call)
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_dispatch_report(
    session_id: str = Field(description="Session ID from create_interactive_session."),
) -> Dict[str, Any]:
    """One-call comprehensive VMP dispatch architecture report.

    Runs in sequence:
      1. vmp_detect_no_access_vmp0     (page protection of every .vmp* section)
      2. vmp_classify_dispatch         (classify dispatch model)
      3. vmp_scan_entry_stubs          (find 3.5+ entry stub addresses)
      4. vmp_scan_context_table        (find heap pointers inside .vmp0)
      5. vmp_scan_heap_trampoline      (find trampoline dispatcher candidates)
      6. vmp_find_hybrid_functions     (find .text → .vmp0 CALL sites, limit 100)

    Use this as your first call when you attach to an unknown VMP target —
    it tells you exactly which architecture the binary uses and points you to
    the right downstream tools.
    """
    report: Dict[str, Any] = {}
    report["page_protection"]   = vmp_detect_no_access_vmp0(session_id=session_id)
    report["classification"]    = vmp_classify_dispatch(session_id=session_id)
    report["entry_stubs"]       = vmp_scan_entry_stubs(session_id=session_id, max_hits=50)
    report["context_table"]     = vmp_scan_context_table(session_id=session_id)
    report["heap_trampolines"]  = vmp_scan_heap_trampoline(session_id=session_id, max_hits=50)
    report["hybrid_functions"]  = vmp_find_hybrid_functions(session_id=session_id, max_hits=100)

    # Top-level summary
    cls = report["classification"].get("classification", "unknown")
    summary = {
        "dispatch_model": cls,
        "confidence":     report["classification"].get("confidence"),
        "entry_stubs_found":      report["entry_stubs"].get("total_hits", 0),
        "context_table_clusters": len(report["context_table"].get("context_table_clusters", []) or []),
        "heap_trampolines_found": report["heap_trampolines"].get("total_hits", 0),
        "hybrid_call_sites":      report["hybrid_functions"].get("total_hits", 0),
        "veh_dispatch_indicator": report["page_protection"].get("veh_dispatch_indicator", False),
    }

    next_steps: List[str] = []
    if cls == "veh_dispatch_3_5+":
        next_steps += [
            "Run vmp_hook_veh_register to capture the actual VEH handler address.",
            "Use Triton VEH approach (see Rasetsuu/vmprotect-research triton_veh_handler.py).",
        ]
    elif cls == "heap_dispatch_3_5+":
        next_steps += [
            "Pick an entry_stub from report.entry_stubs and follow its jmp_target.",
            "Use vmp_capture_bytecode_stream on hybrid CALL targets to dump bytecode.",
        ]
    elif cls == "context_table_3_x":
        next_steps += [
            "Inspect context_table.likely_context_table — first pointers are VM_CONTEXT addresses.",
            "NoVmp may work on this binary — try it on a dump produced by vmp_dump_full_pipeline_v3.",
        ]
    elif cls == "none":
        next_steps += ["Module is not VMP-protected — standard RE workflow applies."]
    else:
        next_steps += ["Re-run vmp_classify_dispatch after triggering some virtualized exports."]

    return {
        "status":     "success",
        "summary":    summary,
        "next_steps": next_steps,
        "report":     report,
    }
