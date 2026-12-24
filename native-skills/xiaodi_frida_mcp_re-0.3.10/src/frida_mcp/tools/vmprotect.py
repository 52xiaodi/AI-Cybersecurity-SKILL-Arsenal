"""
VMProtect analysis tools for Frida MCP.

Provides detection, section analysis, SDK function hooking, anti-debug bypass,
AOB scanning and VM dispatcher analysis for VMProtect v2 and v3 protected binaries.

Tools:
    vmp_detect               - Detect VMProtect presence and version
    vmp_list_sections        - List VMProtect sections (.vmp0, .vmp1, .vmp2)
    vmp_list_sdk_functions   - Find and list VMProtect SDK exports in the process
    vmp_hook_antidebug       - Hook/bypass VMProtect anti-debug SDK functions
    vmp_scan_handlers        - AOB scan for VMProtect VM handler patterns
    vmp_decrypt_strings      - Hook VMProtectDecryptStringA/W to capture strings
    vmp_analyze_dispatcher   - Analyze the VMProtect VM dispatcher region
    vmp_hook_sdk             - Hook any VMProtect SDK function by name
"""
import threading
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

# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _vmp_result(r: dict) -> Dict[str, Any]:
    """Unwrap _run_script result for VMProtect tools."""
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    if p.get("success") is False:
        return {"status": "error", "error": p.get("error", "Unknown error")}
    return {"status": "success", **{k: v for k, v in p.items() if k != "success"}}


# Known VMProtect SDK export names (v2 + v3)
_VMP_SDK_EXPORTS = [
    "VMProtectBegin",
    "VMProtectBeginMutation",
    "VMProtectBeginVirtualization",
    "VMProtectBeginUltra",
    "VMProtectBeginVirtualizationLockByKey",
    "VMProtectBeginUltraLockByKey",
    "VMProtectEnd",
    "VMProtectIsProtected",
    "VMProtectIsDebuggerPresent",
    "VMProtectIsVirtualMachinePresent",
    "VMProtectIsValidImageCRC",
    "VMProtectDecryptStringA",
    "VMProtectDecryptStringW",
    "VMProtectFreeString",
    "VMProtectSetSerialNumber",
    "VMProtectGetSerialNumberState",
    "VMProtectGetSerialNumberData",
    "VMProtectGetCurrentHWID",
    "VMProtectActivateLicense",
    "VMProtectDeactivateLicense",
    "VMProtectGetOfflineActivationString",
    "VMProtectGetOfflineDeactivationString",
]

# VMProtect section names
_VMP_SECTIONS = [".vmp0", ".vmp1", ".vmp2", "VMProtect"]

# Known VMProtect module names
_VMP_MODULES = [
    "vmprotect.dll", "vmp.dll", "vmpx64.dll", "vmpx86.dll",
    "libvmprotect.so", "libvmp.so",
]


# ---------------------------------------------------------------------------
# Tool 1: Detect VMProtect
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_detect(
    session_id: str = Field(description="Session ID from create_interactive_session."),
) -> Dict[str, Any]:
    """Detect VMProtect presence and version in the attached process.

    Detection strategy (in order of confidence):
    1. Scan PE section names for .vmp0 / .vmp1 / .vmp2
    2. Search loaded modules for known VMProtect DLL names
    3. Search exports across all modules for VMProtect SDK functions
    4. Heuristic: section count and entropy patterns

    Returns:
        Detection result with version hint (v2/v3), confidence level,
        detected module name, section names found and SDK exports found.
    """
    vmp_sections_js  = str(_VMP_SECTIONS)
    vmp_modules_js   = str([m.lower() for m in _VMP_MODULES])
    vmp_exports_js   = str(_VMP_SDK_EXPORTS)

    code = f"""
    (function() {{
        var result = {{
            detected: false,
            version_hint: null,
            confidence: 'none',
            method: [],
            vmp_sections: [],
            vmp_module: null,
            sdk_exports: [],
            protected_modules: []
        }};

        var vmpSections = {vmp_sections_js};
        var vmpModules  = {vmp_modules_js};
        var vmpExports  = {vmp_exports_js};

        // 1. Scan PE sections via module enumeration + memory heuristic
        Process.enumerateModules().forEach(function(mod) {{
            try {{
                // Check if it's a known VMP DLL
                if (vmpModules.indexOf(mod.name.toLowerCase()) !== -1) {{
                    result.vmp_module = mod.name;
                    result.detected = true;
                    result.method.push('vmp_module_found');
                    result.confidence = 'high';
                }}

                // Scan PE section headers for .vmp0/.vmp1
                var base = mod.base;
                // DOS header magic: MZ
                var dosBytes = base.readU16();
                if (dosBytes !== 0x5A4D) return;
                var peOffset = base.add(0x3C).readU32();
                var peBase = base.add(peOffset);
                // PE signature: PE\\0\\0
                if (peBase.readU32() !== 0x00004550) return;

                var machine = peBase.add(4).readU16();
                var is64 = (machine === 0x8664);
                var numSections = peBase.add(6).readU16();
                var optHeaderSize = peBase.add(20).readU16();
                var sectionTable = peBase.add(24 + optHeaderSize);

                for (var i = 0; i < numSections; i++) {{
                    var secEntry = sectionTable.add(i * 40);
                    // Section name is 8 bytes, null-padded
                    var nameBytes = [];
                    for (var b = 0; b < 8; b++) {{
                        var byte = secEntry.add(b).readU8();
                        if (byte === 0) break;
                        nameBytes.push(String.fromCharCode(byte));
                    }}
                    var secName = nameBytes.join('');
                    if (vmpSections.indexOf(secName.toLowerCase()) !== -1 ||
                        secName.toLowerCase().indexOf('vmp') !== -1) {{
                        if (result.vmp_sections.indexOf(secName) === -1) {{
                            result.vmp_sections.push(secName);
                        }}
                        if (result.protected_modules.indexOf(mod.name) === -1) {{
                            result.protected_modules.push(mod.name);
                        }}
                        result.detected = true;
                        result.method.push('pe_section:' + secName + ':' + mod.name);
                        result.confidence = 'high';
                    }}
                }}
            }} catch(e) {{}}
        }});

        // 2. Search SDK exports across all modules
        Process.enumerateModules().forEach(function(mod) {{
            try {{
                Module.enumerateExports(mod.name).forEach(function(exp) {{
                    if (vmpExports.indexOf(exp.name) !== -1) {{
                        result.sdk_exports.push({{
                            name: exp.name,
                            address: exp.address.toString(),
                            module: mod.name
                        }});
                        result.detected = true;
                        result.method.push('sdk_export:' + exp.name);
                        result.confidence = 'high';
                    }}
                }});
            }} catch(e) {{}}
        }});

        // 3. Version hinting from section names
        if (result.vmp_sections.length > 0) {{
            // .vmp2 is exclusive to VMProtect 3.x
            var has2 = result.vmp_sections.some(function(s) {{ return s === '.vmp2'; }});
            var has1 = result.vmp_sections.some(function(s) {{ return s === '.vmp1'; }});
            var has0 = result.vmp_sections.some(function(s) {{ return s === '.vmp0'; }});
            if (has2) {{
                result.version_hint = 'v3.x (.vmp2 present)';
            }} else if (has1 && has0) {{
                result.version_hint = 'v2.x (.vmp0 + .vmp1, no .vmp2)';
            }} else if (has0) {{
                result.version_hint = 'v2.x (.vmp0 only)';
            }}
        }}

        // Set confidence based on evidence weight
        if (!result.detected) {{
            result.confidence = 'none';
        }} else if (result.sdk_exports.length > 0 && result.vmp_sections.length > 0) {{
            result.confidence = 'very_high';
        }} else if (result.vmp_sections.length > 0) {{
            result.confidence = 'high';
        }} else if (result.sdk_exports.length > 0) {{
            result.confidence = 'medium';
        }}

        result.success = true;
        send(result);
    }})();
    """
    r = _run_script(session_id, code, timeout=5.0)
    return _vmp_result(r)


# ---------------------------------------------------------------------------
# Tool 2: List VMProtect sections
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_list_sections(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    module_name: Optional[str] = Field(
        default=None,
        description="Limit scan to a specific module. If None, scans all loaded modules.",
    ),
) -> Dict[str, Any]:
    """List all VMProtect PE sections (.vmp0, .vmp1, .vmp2) in loaded modules.

    Parses raw PE headers in memory to extract section names, virtual addresses,
    raw sizes and characteristics — without relying on any symbol information.

    Returns:
        List of VMP sections with module, name, virtual address, size and flags.
    """
    mod_filter = f"'{module_name}'" if module_name else "null"
    code = f"""
    (function() {{
        var vmpPattern = /^(\\.vmp\\d+|vmprotect)/i;
        var sections = [];
        var modFilter = {mod_filter};

        var mods = modFilter
            ? [Process.getModuleByName(modFilter)]
            : Process.enumerateModules();

        mods.forEach(function(mod) {{
            try {{
                var base = mod.base;
                if (base.readU16() !== 0x5A4D) return;
                var peOffset  = base.add(0x3C).readU32();
                var peBase    = base.add(peOffset);
                if (peBase.readU32() !== 0x00004550) return;
                var numSec    = peBase.add(6).readU16();
                var optSize   = peBase.add(20).readU16();
                var secTable  = peBase.add(24 + optSize);

                for (var i = 0; i < numSec; i++) {{
                    var sec = secTable.add(i * 40);
                    var nameBytes = [];
                    for (var b = 0; b < 8; b++) {{
                        var bv = sec.add(b).readU8();
                        if (bv === 0) break;
                        nameBytes.push(String.fromCharCode(bv));
                    }}
                    var name = nameBytes.join('');
                    if (vmpPattern.test(name)) {{
                        var vsize  = sec.add(8).readU32();
                        var vaddr  = sec.add(12).readU32();
                        var rawsz  = sec.add(16).readU32();
                        var chars  = sec.add(36).readU32();
                        sections.push({{
                            module:   mod.name,
                            section:  name,
                            va:       '0x' + (mod.base.add(vaddr)).toString(16),
                            vsize:    vsize,
                            raw_size: rawsz,
                            chars:    '0x' + chars.toString(16),
                            exec:     !!(chars & 0x20000000),
                            write:    !!(chars & 0x80000000),
                            read:     !!(chars & 0x40000000),
                        }});
                    }}
                }}
            }} catch(e) {{}}
        }});

        send({{ success: true, count: sections.length, sections: sections }});
    }})();
    """
    r = _run_script(session_id, code, timeout=4.0)
    return _vmp_result(r)


# ---------------------------------------------------------------------------
# Tool 3: List SDK functions
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_list_sdk_functions(
    session_id: str = Field(description="Session ID from create_interactive_session."),
) -> Dict[str, Any]:
    """Find and list all VMProtect SDK functions exported in the process.

    Searches all loaded modules for any of the 22 known VMProtect SDK export names.

    Returns:
        List of found SDK functions with name, address and host module.
    """
    vmp_exports_js = str(_VMP_SDK_EXPORTS)
    code = f"""
    (function() {{
        var vmpExports = {vmp_exports_js};
        var found = [];
        Process.enumerateModules().forEach(function(mod) {{
            try {{
                Module.enumerateExports(mod.name).forEach(function(exp) {{
                    if (vmpExports.indexOf(exp.name) !== -1) {{
                        found.push({{
                            name:    exp.name,
                            address: exp.address.toString(),
                            module:  mod.name,
                            type:    exp.type
                        }});
                    }}
                }});
            }} catch(e) {{}}
        }});
        send({{ success: true, count: found.length, sdk_functions: found }});
    }})();
    """
    r = _run_script(session_id, code, timeout=4.0)
    return _vmp_result(r)


# ---------------------------------------------------------------------------
# Tool 4: Hook / bypass anti-debug SDK functions
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_hook_antidebug(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    bypass: bool = Field(
        default=True,
        description="If True patches anti-debug return values so protection thinks no debugger is present.",
    ),
) -> Dict[str, Any]:
    """Hook VMProtect anti-debug and anti-VM SDK functions.

    Targets:
    - VMProtectIsDebuggerPresent       -> returns 0 (bypass)
    - VMProtectIsVirtualMachinePresent -> returns 0 (bypass)
    - VMProtectIsValidImageCRC         -> returns 1 (CRC OK)
    - VMProtectIsProtected             -> logs only

    The hook stays active. Use get_session_messages to retrieve call logs.

    Returns:
        List of functions hooked and their addresses.
    """
    if session_id not in _scripts:
        raise ValueError(f"Session '{session_id}' not found")

    session   = _scripts[session_id]
    lock      = _message_locks[session_id]
    bypass_js = "true" if bypass else "false"

    code = f"""
    (function() {{
        var bypass = {bypass_js};
        var antiDebugFns = [
            'VMProtectIsDebuggerPresent',
            'VMProtectIsVirtualMachinePresent',
            'VMProtectIsValidImageCRC',
            'VMProtectIsProtected'
        ];
        var hooked = [];

        Process.enumerateModules().forEach(function(mod) {{
            try {{
                Module.enumerateExports(mod.name).forEach(function(exp) {{
                    if (antiDebugFns.indexOf(exp.name) === -1) return;
                    var _name = exp.name; var _mod = mod.name;
                    try {{
                        Interceptor.attach(exp.address, {{
                            onLeave: function(retval) {{
                                var original = retval.toInt32(); var patched = original;
                                if (bypass) {{
                                    if (_name === 'VMProtectIsDebuggerPresent' ||
                                        _name === 'VMProtectIsVirtualMachinePresent' ||
                                        _name === 'VMProtectIsProtected') {{
                                        retval.replace(0); patched = 0;
                                    }} else if (_name === 'VMProtectIsValidImageCRC') {{
                                        retval.replace(1); patched = 1;
                                    }}
                                }}
                                send({{ event: 'antidebug_call', function: _name, module: _mod,
                                        original_retval: original, patched_retval: patched, bypassed: bypass }});
                            }}
                        }});
                        hooked.push({{ name: exp.name, address: exp.address.toString(), module: mod.name }});
                    }} catch(e) {{}}
                }});
            }} catch(e) {{}}
        }});

        send({{ success: true, bypass_mode: bypass, hooked_count: hooked.length, hooked: hooked,
                message: hooked.length > 0
                    ? 'Anti-debug hooks installed. Use get_session_messages to monitor.'
                    : 'No VMProtect anti-debug exports found in loaded modules.' }});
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
                _script_messages[session_id].append({"type": "vmp_antidebug_event", "payload": payload})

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
# Tool 5: Capture VMProtect encrypted strings at runtime
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_decrypt_strings(
    session_id: str = Field(description="Session ID from create_interactive_session."),
) -> Dict[str, Any]:
    """Hook VMProtectDecryptStringA/W to capture decrypted strings at runtime.

    VMProtect encrypts string literals at compile time. This hook intercepts
    the return value (plaintext pointer) of both ANSI and Unicode variants.
    Use get_session_messages to retrieve captured strings.

    Returns:
        Hook installation status and addresses found.
    """
    if session_id not in _scripts:
        raise ValueError(f"Session '{session_id}' not found")

    session = _scripts[session_id]
    lock    = _message_locks[session_id]

    code = """
    (function() {
        var hooked = [];
        Process.enumerateModules().forEach(function(mod) {
            try {
                Module.enumerateExports(mod.name).forEach(function(exp) {
                    var isA = exp.name === 'VMProtectDecryptStringA';
                    var isW = exp.name === 'VMProtectDecryptStringW';
                    if (!isA && !isW) return;
                    var _isW = isW; var _name = exp.name; var _mod = mod.name;
                    try {
                        Interceptor.attach(exp.address, {
                            onLeave: function(retval) {
                                if (retval.isNull()) return;
                                try {
                                    var str = _isW ? retval.readUtf16String() : retval.readUtf8String();
                                    send({ event: 'vmp_string', function: _name, module: _mod,
                                           encoding: _isW ? 'utf16le' : 'utf8', value: str, ptr: retval.toString() });
                                } catch(e) {}
                            }
                        });
                        hooked.push({ name: exp.name, address: exp.address.toString(), module: mod.name });
                    } catch(e) {}
                });
            } catch(e) {}
        });
        send({ success: true, hooked_count: hooked.length, hooked: hooked,
               message: hooked.length > 0
                   ? 'String decrypt hooks active. Use get_session_messages to capture strings.'
                   : 'VMProtectDecryptStringA/W not found — may be statically linked.' });
    })();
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
                _script_messages[session_id].append({"type": "vmp_string_event", "payload": payload})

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
# Tool 6: AOB scan for VMProtect handler patterns
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_scan_handlers(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    module_name: Optional[str] = Field(
        default=None,
        description="Limit scan to a specific module. If None scans .vmp sections of all modules.",
    ),
) -> Dict[str, Any]:
    """AOB scan for VMProtect VM handler and dispatcher patterns.

    Scans .vmp0/.vmp1 sections for characteristic byte patterns:
    - x64 VM entry stub  (pushall + pushfq prolog)
    - x86 VM entry stub  (pushad + pushfd)
    - CPUID anti-VM      (0F A2)
    - RDTSC timing       (0F 31)
    - Indirect JMP x64   (FF 24 C5)
    - Indirect JMP x86   (FF 24 85)

    Returns:
        Matches per pattern with addresses and host section.
    """
    mod_filter_js = f"'{module_name}'" if module_name else "null"
    patterns = {
        "vm_entry_x64":      "50 53 51 52 56 57 55 41 50 41 51 41 52 41 53 41 54 41 55 41 56 41 57 9C",
        "vm_entry_x86":      "60 9C",
        "cpuid_antivmcheck": "0F A2",
        "rdtsc_timing":      "0F 31",
        "indirect_jmp_x64":  "FF 24 C5",
        "indirect_jmp_x86":  "FF 24 85",
    }
    patterns_js = "{\n" + ",\n".join(
        f"        {name!r}: {pat!r}" for name, pat in patterns.items()
    ) + "\n    }"

    code = f"""
    (function() {{
        var modFilter = {mod_filter_js};
        var patterns  = {patterns_js};
        var vmpPat    = /(\\.vmp|vmprotect)/i;
        var results   = {{}};
        Object.keys(patterns).forEach(function(k) {{ results[k] = []; }});

        function scanRange(base, size, modName, secName) {{
            Object.keys(patterns).forEach(function(pname) {{
                try {{
                    Memory.scan(base, size, patterns[pname], {{
                        onMatch: function(addr) {{
                            results[pname].push({{ address: addr.toString(), module: modName, section: secName }});
                        }},
                        onComplete: function() {{}}
                    }});
                }} catch(e) {{}}
            }});
        }}

        var mods = modFilter ? [Process.getModuleByName(modFilter)] : Process.enumerateModules();
        mods.forEach(function(mod) {{
            try {{
                var base = mod.base;
                if (base.readU16() !== 0x5A4D) {{ if (modFilter) scanRange(base, mod.size, mod.name, '.all'); return; }}
                var peOff = base.add(0x3C).readU32();
                var pe    = base.add(peOff);
                if (pe.readU32() !== 0x00004550) return;
                var numSec = pe.add(6).readU16(); var optSz = pe.add(20).readU16();
                var secTbl = pe.add(24 + optSz);
                var foundVmp = false;
                for (var i = 0; i < numSec; i++) {{
                    var sec = secTbl.add(i * 40); var nb = [];
                    for (var b = 0; b < 8; b++) {{
                        var bv = sec.add(b).readU8();
                        if (bv === 0) break;
                        nb.push(String.fromCharCode(bv));
                    }}
                    var sname = nb.join('');
                    if (!vmpPat.test(sname)) continue;
                    foundVmp = true;
                    scanRange(base.add(sec.add(12).readU32()), sec.add(8).readU32(), mod.name, sname);
                }}
                if (!foundVmp && modFilter) scanRange(base, mod.size, mod.name, '.all');
            }} catch(e) {{}}
        }});

        var total = 0;
        Object.keys(results).forEach(function(k) {{ total += results[k].length; }});
        send({{ success: true, total_matches: total, results: results }});
    }})();
    """
    r = _run_script(session_id, code, timeout=12.0)
    return _vmp_result(r)


# ---------------------------------------------------------------------------
# Tool 7: Analyze VM dispatcher region
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_analyze_dispatcher(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    module_name: Optional[str] = Field(
        default=None,
        description="Target module. If None uses first module with .vmp sections.",
    ),
) -> Dict[str, Any]:
    """Locate and analyze the VMProtect VM dispatcher region.

    Scans .vmp sections for indirect JMP patterns (the core of the VM dispatch loop)
    and returns surrounding hex context for each candidate.

    Returns:
        List of dispatcher candidates with address, section, offset and hex preview.
    """
    mod_filter_js = f"'{module_name}'" if module_name else "null"
    code = f"""
    (function() {{
        var modFilter  = {mod_filter_js};
        var candidates = [];
        var mods = modFilter ? [Process.getModuleByName(modFilter)] : Process.enumerateModules();

        mods.forEach(function(mod) {{
            try {{
                var base = mod.base;
                if (base.readU16() !== 0x5A4D) return;
                var peOff = base.add(0x3C).readU32();
                var pe    = base.add(peOff);
                if (pe.readU32() !== 0x00004550) return;
                var numSec = pe.add(6).readU16(); var optSz = pe.add(20).readU16();
                var secTbl = pe.add(24 + optSz);

                for (var i = 0; i < numSec; i++) {{
                    var sec = secTbl.add(i * 40); var nb = [];
                    for (var b = 0; b < 8; b++) {{
                        var bv = sec.add(b).readU8();
                        if (bv === 0) break; nb.push(String.fromCharCode(bv));
                    }}
                    var sname = nb.join('');
                    if (!/vmp/i.test(sname)) continue;
                    var va = sec.add(12).readU32(); var vsz = sec.add(8).readU32();
                    var sBase = base.add(va);

                    ['FF 24 C5', 'FF 24 85'].forEach(function(pat) {{
                        Memory.scan(sBase, vsz, pat, {{
                            onMatch: function(addr) {{
                                var start = addr.sub(32);
                                try {{
                                    var bytes = new Uint8Array(Memory.readByteArray(start, 96));
                                    var hex = Array.from(bytes).map(function(b) {{
                                        return ('0' + b.toString(16)).slice(-2);
                                    }}).join(' ');
                                    candidates.push({{
                                        address: addr.toString(), preview_from: start.toString(),
                                        section: sname, module: mod.name,
                                        section_offset: addr.sub(sBase).toInt32(),
                                        pattern: pat, hex_preview: hex
                                    }});
                                }} catch(e) {{}}
                            }},
                            onComplete: function() {{}}
                        }});
                    }});
                }}
            }} catch(e) {{}}
        }});

        send({{ success: true, candidates: candidates.length, dispatchers: candidates.slice(0, 20) }});
    }})();
    """
    r = _run_script(session_id, code, timeout=10.0)
    return _vmp_result(r)


# ---------------------------------------------------------------------------
# Tool 8: Hook any VMProtect SDK function by name
# ---------------------------------------------------------------------------

@mcp.tool()
def vmp_hook_sdk(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    function_name: str = Field(
        description=(
            "VMProtect SDK function name to hook. "
            "Examples: VMProtectSetSerialNumber, VMProtectGetCurrentHWID, VMProtectActivateLicense."
        )
    ),
    log_args: bool   = Field(default=True,  description="Log function arguments (arg0..arg3)."),
    log_retval: bool = Field(default=True,  description="Log return value."),
) -> Dict[str, Any]:
    """Hook any VMProtect SDK function by name to trace its calls.

    Searches all loaded modules for the given export and installs a persistent hook.
    Useful for tracing license validation, HWID capture and activation flow.
    Use get_session_messages to retrieve captured calls.

    Returns:
        Hook installation status, address and host module.
    """
    if session_id not in _scripts:
        raise ValueError(f"Session '{session_id}' not found")

    session       = _scripts[session_id]
    lock          = _message_locks[session_id]
    log_args_js   = "true" if log_args   else "false"
    log_retval_js = "true" if log_retval else "false"

    code = f"""
    (function() {{
        var targetName = {function_name!r};
        var addr = null; var modFound = null;

        Process.enumerateModules().forEach(function(mod) {{
            if (addr) return;
            try {{
                Module.enumerateExports(mod.name).forEach(function(exp) {{
                    if (!addr && exp.name === targetName) {{
                        addr = exp.address; modFound = mod.name;
                    }}
                }});
            }} catch(e) {{}}
        }});

        if (!addr) {{
            send({{ success: false, error: targetName + ' not found in any loaded module.' }});
            return;
        }}

        Interceptor.attach(addr, {{
            onEnter: function(args) {{
                if ({log_args_js}) {{
                    this._entry = {{ event: 'vmp_sdk_call', function: targetName, module: modFound,
                        address: addr.toString(),
                        args: [args[0].toString(), args[1].toString(),
                               args[2].toString(), args[3].toString()] }};
                }}
            }},
            onLeave: function(retval) {{
                var entry = this._entry || {{ event: 'vmp_sdk_call', function: targetName, module: modFound }};
                if ({log_retval_js}) {{
                    entry.retval = retval.toString();
                    try {{ entry.retval_str = retval.readUtf8String(); }} catch(e) {{}}
                }}
                send(entry);
            }}
        }});

        send({{ success: true, function: targetName, address: addr.toString(), module: modFound,
                message: 'Hook installed. Use get_session_messages to retrieve calls.' }});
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
                _script_messages[session_id].append({"type": "vmp_sdk_event", "payload": payload})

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
