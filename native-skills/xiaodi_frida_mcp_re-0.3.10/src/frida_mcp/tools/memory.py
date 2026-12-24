"""
Memory read/write/scan tools for Frida MCP.
"""
from typing import Dict, List, Optional, Any
from pydantic import Field
from ..server import mcp, _scripts, _run_script

@mcp.tool()
def read_memory(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    address: str = Field(description="Memory address to read from (hex string, e.g. '0x7ff000')."),
    size: int = Field(description="Number of bytes to read."),
) -> Dict[str, Any]:
    """Read raw bytes from a memory address in the attached process.

    Returns:
        Hex string of the bytes read.
    """
    code = f"""
    (function() {{
        try {{
            var addr = ptr({address!r});
            var bytes = Memory.readByteArray(addr, {size});
            var hex = Array.from(new Uint8Array(bytes)).map(function(b) {{
                return ('0' + b.toString(16)).slice(-2);
            }}).join(' ');
            send({{ success: true, address: addr.toString(), size: {size}, hex: hex }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=1.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def write_memory(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    address: str = Field(description="Memory address to write to (hex string, e.g. '0x7ff000')."),
    hex_bytes: str = Field(description="Hex string of bytes to write, space-separated (e.g. 'DE AD BE EF')."),
) -> Dict[str, Any]:
    """Write bytes to a memory address in the attached process.

    Returns:
        Status of the write operation.
    """
    code = f"""
    (function() {{
        try {{
            var addr = ptr({address!r});
            var hexStr = {hex_bytes!r}.replace(/\\s+/g, '');
            var bytes = [];
            for (var i = 0; i < hexStr.length; i += 2) {{
                bytes.push(parseInt(hexStr.substring(i, i+2), 16));
            }}
            Memory.protect(addr, bytes.length, 'rwx');
            Memory.writeByteArray(addr, bytes);
            send({{ success: true, address: addr.toString(), bytes_written: bytes.length }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=1.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def scan_memory_pattern(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    pattern: str = Field(description="Byte pattern to scan for, with wildcards supported (e.g. 'DE AD ?? BE EF')."),
    module_name: Optional[str] = Field(default=None, description="Limit scan to a specific module. If None, scans all readable memory."),
) -> Dict[str, Any]:
    """Scan process memory for a byte pattern (AOB scan) with wildcard support.

    Returns:
        List of matching addresses found.
    """
    if module_name:
        code = f"""
        (function() {{
            var matches = [];
            var m = Process.getModuleByName({module_name!r});
            Memory.scan(m.base, m.size, {pattern!r}, {{
                onMatch: function(addr, size) {{ matches.push(addr.toString()); }},
                onComplete: function() {{ send({{ matches: matches }}); }}
            }});
        }})();
        """
    else:
        code = f"""
        (function() {{
            var matches = [];
            var ranges = Process.enumerateRanges('r--');
            var pending = ranges.length;
            if (pending === 0) {{ send({{ matches: [] }}); return; }}
            ranges.forEach(function(range) {{
                try {{
                    Memory.scan(range.base, range.size, {pattern!r}, {{
                        onMatch: function(addr, size) {{ matches.push(addr.toString()); }},
                        onComplete: function() {{
                            pending--;
                            if (pending === 0) {{ send({{ matches: matches }}); }}
                        }}
                    }});
                }} catch(e) {{
                    pending--;
                    if (pending === 0) {{ send({{ matches: matches }}); }}
                }}
            }});
        }})();
        """
    r = _run_script(session_id, code, timeout=5.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (scan timed out)"}
    p = r["payloads"][0]
    return {"status": "success", "pattern": pattern, "matches": p["matches"], "count": len(p["matches"])}


@mcp.tool()
def read_pointer(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    address: str = Field(description="Memory address to read a pointer from (hex string)."),
) -> Dict[str, Any]:
    """Read a pointer-sized value from a memory address (4 or 8 bytes depending on arch).

    Returns:
        The pointer value as a hex string.
    """
    code = f"""
    (function() {{
        try {{
            var val = ptr({address!r}).readPointer();
            send({{ success: true, address: {address!r}, value: val.toString() }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=1.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def resolve_symbol(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    module_name: str = Field(description="Name of the module containing the symbol."),
    symbol_name: str = Field(description="Name of the exported symbol to resolve."),
) -> Dict[str, Any]:
    """Resolve the absolute address of an exported symbol in a module.

    Returns:
        The resolved address as a hex string.
    """
    code = f"""
    (function() {{
        try {{
            var addr = Module.getExportByName({module_name!r}, {symbol_name!r});
            send({{ success: true, module: {module_name!r}, symbol: {symbol_name!r}, address: addr.toString() }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=1.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def enumerate_memory_ranges(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    protection: str = Field(default="---", description="Filter by protection flags (e.g. 'r--', 'rw-', 'r-x', '---' for all)."),
) -> Dict[str, Any]:
    """Enumerate all memory ranges/regions of the attached process.

    Returns:
        List of memory ranges with base, size, protection and file mapping info.
    """
    prot_filter = protection if protection != "---" else None
    if prot_filter:
        code = f"""
        (function() {{
            var ranges = Process.enumerateRanges({prot_filter!r}).map(function(r) {{
                return {{ base: r.base.toString(), size: r.size, protection: r.protection, file: r.file ? r.file.path : null }};
            }});
            send({{ ranges: ranges }});
        }})();
        """
    else:
        code = """
        (function() {
            var ranges = Process.enumerateRanges({ protection: '---', coalesce: false }).map(function(r) {
                return { base: r.base.toString(), size: r.size, protection: r.protection, file: r.file ? r.file.path : null };
            });
            send({ ranges: ranges });
        })();
        """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    return {"status": "success", "count": len(p["ranges"]), "ranges": p["ranges"]}


@mcp.tool()
def get_process_architecture(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
) -> Dict[str, Any]:
    """Get the architecture and platform information of the attached process.

    Returns:
        Architecture (x64, arm64, etc.), platform, pointer size and page size.
    """
    code = """
    (function() {
        send({
            arch: Process.arch,
            platform: Process.platform,
            pointerSize: Process.pointerSize,
            pageSize: Process.pageSize,
            pid: Process.id
        });
    })();
    """
    r = _run_script(session_id, code, timeout=1.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    return {"status": "success", **p}


@mcp.tool()
def find_symbol_by_pattern(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    pattern: str = Field(description="Regex or partial name pattern to search for among all module exports."),
    module_name: Optional[str] = Field(default=None, description="Limit search to a specific module. If None, searches all loaded modules."),
) -> Dict[str, Any]:
    """Search for exported symbols matching a name pattern across all (or a specific) module.

    Returns:
        List of matching symbols with their module, name and address.
    """
    if module_name:
        code = f"""
        (function() {{
            var results = [];
            var re = new RegExp({pattern!r}, 'i');
            Module.enumerateExports({module_name!r}).forEach(function(e) {{
                if (re.test(e.name)) {{
                    results.push({{ module: {module_name!r}, name: e.name, type: e.type, address: e.address.toString() }});
                }}
            }});
            send({{ results: results }});
        }})();
        """
    else:
        code = f"""
        (function() {{
            var results = [];
            var re = new RegExp({pattern!r}, 'i');
            Process.enumerateModules().forEach(function(m) {{
                try {{
                    Module.enumerateExports(m.name).forEach(function(e) {{
                        if (re.test(e.name)) {{
                            results.push({{ module: m.name, name: e.name, type: e.type, address: e.address.toString() }});
                        }}
                    }});
                }} catch(ex) {{}}
            }});
            send({{ results: results }});
        }})();
        """
    r = _run_script(session_id, code, timeout=3.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    return {"status": "success", "pattern": pattern, "count": len(p["results"]), "results": p["results"]}


@mcp.tool()
def read_string_at(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    address: str = Field(description="Memory address to read a string from (hex string)."),
    encoding: str = Field(default="utf8", description="String encoding: 'utf8', 'utf16le', or 'ansi'."),
) -> Dict[str, Any]:
    """Read a null-terminated string from a memory address in the attached process.

    Returns:
        The string value found at the given address.
    """
    read_fn = {
        "utf8": "readUtf8String",
        "utf16le": "readUtf16String",
        "ansi": "readAnsiString",
    }.get(encoding, "readUtf8String")
    code = f"""
    (function() {{
        try {{
            var val = ptr({address!r}).{read_fn}();
            send({{ success: true, address: {address!r}, encoding: {encoding!r}, value: val }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=1.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


