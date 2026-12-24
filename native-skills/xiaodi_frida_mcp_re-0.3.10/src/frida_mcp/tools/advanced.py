"""
Advanced session management and memory tools for Frida MCP.

New tools:
- list_sessions        : list all active sessions
- close_session        : detach and clean up a session
- read_memory_typed    : read typed values (int8..float..double) from an address
- dump_memory_region   : dump a full memory region to hex + ASCII
- follow_pointer_chain : follow a chain of pointer offsets and return each step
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
# Session management
# ---------------------------------------------------------------------------

@mcp.tool()
def list_sessions() -> Dict[str, Any]:
    """List all currently active Frida sessions.

    Returns:
        A list of session IDs with basic metadata (process ID, creation time).
    """
    sessions = []
    for sid in list(_scripts.keys()):
        # session_id format: "session_{pid}_{timestamp}"
        parts = sid.split("_")
        pid = int(parts[1]) if len(parts) >= 3 and parts[1].isdigit() else None
        ts  = int(parts[2]) if len(parts) >= 3 and parts[2].isdigit() else None
        persistent_count = len(global_persistent_scripts.get(sid, []))
        sessions.append({
            "session_id": sid,
            "pid": pid,
            "created_at": ts,
            "persistent_scripts": persistent_count,
        })
    return {
        "status": "success",
        "count": len(sessions),
        "sessions": sessions,
    }


@mcp.tool()
def close_session(
    session_id: str = Field(description="The session ID to close and clean up."),
) -> Dict[str, Any]:
    """Detach from the target process and clean up all session resources.

    Unloads all persistent scripts, removes message queues and locks,
    and detaches the Frida session.

    Returns:
        Status of the close operation.
    """
    if session_id not in _scripts:
        return {"status": "error", "error": f"Session '{session_id}' not found."}

    errors = []

    # 1. Unload persistent scripts
    for script in global_persistent_scripts.pop(session_id, []):
        try:
            script.unload()
        except Exception as e:
            errors.append(f"script unload: {e}")

    # 2. Detach the Frida session
    session = _scripts.pop(session_id, None)
    if session:
        try:
            session.detach()
        except Exception as e:
            errors.append(f"session detach: {e}")

    # 3. Clean up message state
    _script_messages.pop(session_id, None)
    _message_locks.pop(session_id, None)

    return {
        "status": "success" if not errors else "partial",
        "session_id": session_id,
        "message": "Session closed.",
        "warnings": errors,
    }


# ---------------------------------------------------------------------------
# Typed memory read
# ---------------------------------------------------------------------------

_TYPED_READ_JS = {
    "int8":    "readS8",
    "uint8":   "readU8",
    "int16":   "readS16",
    "uint16":  "readU16",
    "int32":   "readS32",
    "uint32":  "readU32",
    "int64":   "readS64",
    "uint64":  "readU64",
    "float":   "readFloat",
    "double":  "readDouble",
    "pointer": "readPointer",
}


@mcp.tool()
def read_memory_typed(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    address: str = Field(description="Memory address to read from (hex string, e.g. '0x7ff000')."),
    type: str = Field(
        default="uint32",
        description=(
            "Data type to read. One of: "
            "int8, uint8, int16, uint16, int32, uint32, int64, uint64, float, double, pointer."
        ),
    ),
) -> Dict[str, Any]:
    """Read a typed scalar value from a memory address.

    Unlike read_memory (which returns raw bytes), this returns the value
    already interpreted as the requested type — useful for reading health,
    ammo, coordinates, or any primitive field directly.

    Returns:
        The typed value as a string (use float() / int() on the caller side).
    """
    read_fn = _TYPED_READ_JS.get(type)
    if read_fn is None:
        return {
            "status": "error",
            "error": f"Unknown type '{type}'. Valid: {', '.join(_TYPED_READ_JS)}",
        }

    code = f"""
    (function() {{
        try {{
            var v = ptr({address!r}).{read_fn}();
            send({{ success: true, address: {address!r}, type: {type!r}, value: v.toString() }});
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


# ---------------------------------------------------------------------------
# Dump memory region
# ---------------------------------------------------------------------------

@mcp.tool()
def dump_memory_region(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    address: str = Field(description="Start address of the region (hex string)."),
    size: int = Field(description="Number of bytes to dump. Max recommended: 4096."),
    bytes_per_row: int = Field(default=16, description="Bytes displayed per row in the hex dump (8 or 16)."),
) -> Dict[str, Any]:
    """Dump a memory region as a formatted hex + ASCII view.

    Similar to a hex editor view — each row shows the offset, hex bytes, and
    printable ASCII characters. Useful for inspecting struct layouts, strings,
    and raw data quickly.

    Returns:
        Raw hex bytes and a formatted hex-dump string.
    """
    if size > 65536:
        return {"status": "error", "error": "size too large — maximum is 65536 bytes per call."}

    code = f"""
    (function() {{
        try {{
            var base = ptr({address!r});
            var bytes = new Uint8Array(Memory.readByteArray(base, {size}));
            var bpr = {bytes_per_row};
            var lines = [];
            for (var i = 0; i < bytes.length; i += bpr) {{
                var offset = ('0000000' + i.toString(16)).slice(-8);
                var chunk = Array.prototype.slice.call(bytes, i, i + bpr);
                var hex = chunk.map(function(b) {{
                    return ('0' + b.toString(16)).slice(-2);
                }}).join(' ');
                // pad last row
                var pad = (bpr - chunk.length) * 3;
                for (var p = 0; p < pad; p++) hex += ' ';
                var ascii = chunk.map(function(b) {{
                    return (b >= 0x20 && b < 0x7f) ? String.fromCharCode(b) : '.';
                }}).join('');
                lines.push(offset + '  ' + hex + '  |' + ascii + '|');
            }}
            var rawHex = Array.from(bytes).map(function(b) {{
                return ('0' + b.toString(16)).slice(-2);
            }}).join(' ');
            send({{ success: true, address: base.toString(), size: {size}, raw_hex: rawHex, dump: lines.join('\\n') }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


# ---------------------------------------------------------------------------
# Follow pointer chain
# ---------------------------------------------------------------------------

@mcp.tool()
def follow_pointer_chain(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    base_address: str = Field(description="Starting address (hex string), e.g. '0x7ff12340'."),
    offsets: List[int] = Field(
        description=(
            "List of integer offsets to apply at each step. "
            "At each step: address = readPointer(address) + offset. "
            "Example: [0x0, 0x58, 0x1A0] follows base → +0x0 → +0x58 → +0x1A0."
        )
    ),
) -> Dict[str, Any]:
    """Follow a multi-level pointer chain and return every intermediate address.

    This is the standard technique used in game RE to resolve dynamic object
    addresses from a static base pointer + offsets (e.g. player base → health).

    Returns:
        List of steps, each with the address read and the offset applied.
        The final entry contains the resolved leaf address.
    """
    if not offsets:
        return {"status": "error", "error": "offsets list must not be empty."}

    offsets_js = "[" + ", ".join(str(o) for o in offsets) + "]"

    code = f"""
    (function() {{
        try {{
            var addr = ptr({base_address!r});
            var offsets = {offsets_js};
            var steps = [];
            steps.push({{ step: 0, address: addr.toString(), offset_applied: 0 }});
            for (var i = 0; i < offsets.length; i++) {{
                var deref = addr.readPointer();
                var next  = deref.add(offsets[i]);
                steps.push({{
                    step: i + 1,
                    dereferenced: deref.toString(),
                    offset_applied: offsets[i],
                    address: next.toString(),
                }});
                addr = next;
            }}
            send({{ success: true, base: {base_address!r}, steps: steps, final_address: addr.toString() }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=1.5)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


# ---------------------------------------------------------------------------
# Write memory typed
# ---------------------------------------------------------------------------

_TYPED_WRITE_JS = {
    "int8":    "writeS8",
    "uint8":   "writeU8",
    "int16":   "writeS16",
    "uint16":  "writeU16",
    "int32":   "writeS32",
    "uint32":  "writeU32",
    "int64":   "writeS64",
    "uint64":  "writeU64",
    "float":   "writeFloat",
    "double":  "writeDouble",
}


@mcp.tool()
def write_memory_typed(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    address: str = Field(description="Memory address to write to (hex string, e.g. '0x7ff000')."),
    type: str = Field(
        default="uint32",
        description="Data type to write. One of: int8, uint8, int16, uint16, int32, uint32, int64, uint64, float, double.",
    ),
    value: str = Field(description="Value to write as a string (e.g. '100', '3.14', '0xFF')."),
) -> Dict[str, Any]:
    """Write a typed scalar value to a memory address.

    Convenience wrapper over write_memory for writing single typed values
    without having to manually encode bytes — useful for patching health,
    ammo, speed, or any primitive field directly.

    Returns:
        Status and the value written.
    """
    write_fn = _TYPED_WRITE_JS.get(type)
    if write_fn is None:
        return {
            "status": "error",
            "error": f"Unknown type '{type}'. Valid: {', '.join(_TYPED_WRITE_JS)}",
        }

    # Choose JS conversion based on type
    if type in ("float", "double"):
        js_value = f"parseFloat({value!r})"
    elif type in ("int64", "uint64"):
        js_value = f"ptr({value!r}).toInt32()"  # large ints via ptr trick
    else:
        js_value = f"parseInt({value!r})"

    code = f"""
    (function() {{
        try {{
            var addr = ptr({address!r});
            Memory.protect(addr, 8, 'rwx');
            addr.{write_fn}({js_value});
            send({{ success: true, address: {address!r}, type: {type!r}, value_written: {value!r} }});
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


# ---------------------------------------------------------------------------
# Watch address (memory watchpoint via polling)
# ---------------------------------------------------------------------------

@mcp.tool()
def watch_address(
    session_id: str = Field(description="Session ID from create_interactive_session."),
    address: str = Field(description="Memory address to watch (hex string)."),
    type: str = Field(
        default="uint32",
        description="Type of value to read at each poll. One of: int8, uint8, int16, uint16, int32, uint32, int64, uint64, float, double, pointer.",
    ),
    interval_ms: int = Field(default=500, description="Polling interval in milliseconds (min 100, max 5000)."),
    duration_ms: int = Field(default=5000, description="Total watch duration in milliseconds (max 30000)."),
) -> Dict[str, Any]:
    """Watch a memory address and report its value at regular intervals.

    Polls the address every `interval_ms` ms for `duration_ms` ms total,
    sending a message each time the value changes.
    Use get_session_messages to retrieve the captured changes.

    Returns:
        Status of watch installation.
    """
    interval_ms = max(100, min(interval_ms, 5000))
    duration_ms = max(200, min(duration_ms, 30000))

    read_fn = _TYPED_READ_JS.get(type)
    if read_fn is None:
        return {
            "status": "error",
            "error": f"Unknown type '{type}'. Valid: {', '.join(_TYPED_READ_JS)}",
        }

    if session_id not in _scripts:
        raise ValueError(f"Session '{session_id}' not found")

    session = _scripts[session_id]
    lock = _message_locks[session_id]

    code = f"""
    (function() {{
        var addr = ptr({address!r});
        var lastVal = null;
        var ticks = 0;
        var maxTicks = Math.floor({duration_ms} / {interval_ms});

        function poll() {{
            try {{
                var v = addr.{read_fn}().toString();
                if (v !== lastVal) {{
                    send({{ event: 'change', address: {address!r}, type: {type!r}, value: v, tick: ticks }});
                    lastVal = v;
                }}
            }} catch(e) {{
                send({{ event: 'error', address: {address!r}, error: e.toString() }});
            }}
            ticks++;
            if (ticks >= maxTicks) {{
                send({{ event: 'done', address: {address!r}, ticks: ticks }});
            }} else {{
                setTimeout(poll, {interval_ms});
            }}
        }}

        send({{ started: true, address: {address!r}, type: {type!r}, interval_ms: {interval_ms}, duration_ms: {duration_ms} }});
        setTimeout(poll, {interval_ms});
    }})();
    """
    confirmed = threading.Event()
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
                _script_messages[session_id].append({"type": "watch_event", "payload": payload})

    script = session.create_script(code)
    script.on("message", on_msg)
    if session_id not in global_persistent_scripts:
        global_persistent_scripts[session_id] = []
    global_persistent_scripts[session_id].append(script)
    script.load()
    confirmed.wait(timeout=2.0)

    p = init_result[0]
    if p is None:
        return {"status": "error", "error": "No response from script (timed out)"}
    if p.get("started"):
        return {
            "status": "success",
            "address": address,
            "type": type,
            "interval_ms": interval_ms,
            "duration_ms": duration_ms,
            "message": "Watch active. Use get_session_messages to retrieve value changes.",
        }
    return {"status": "error", "error": str(p)}
