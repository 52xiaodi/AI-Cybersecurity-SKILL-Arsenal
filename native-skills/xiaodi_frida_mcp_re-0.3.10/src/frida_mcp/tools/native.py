"""
NativeFunction and NativeCallback tools for Frida MCP.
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


@mcp.tool()
def call_native_function(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    address: str = Field(description="Address of the function to call (hex string)."),
    return_type: str = Field(default="pointer", description="Return type: pointer, int, uint, long, ulong, int8, uint8, int16, uint16, int32, uint32, int64, uint64, float, double, bool, void."),
    arg_types: List[str] = Field(default=[], description="List of argument types (same options as return_type)."),
    args: List[str] = Field(default=[], description="List of arguments as strings (converted based on arg_types)."),
) -> Dict[str, Any]:
    """Call a native function in the attached process.

    Uses Frida's NativeFunction to invoke a function at the given address with the
    specified arguments and return type.

    Returns:
        The result of the function call.
    """
    # Build arg type JS array
    arg_types_js = "[" + ", ".join([f"'{t}'" for t in arg_types]) + "]"

    # Build argument conversion
    call_args = []
    for arg_type, arg in zip(arg_types, args):
        if arg_type == "pointer":
            call_args.append(f"ptr({arg!r})")
        elif arg_type in ("float", "double"):
            call_args.append(f"parseFloat({arg!r})")
        elif arg_type == "bool":
            call_args.append(f"({arg!r}.toLowerCase() === 'true')")
        else:
            call_args.append(f"parseInt({arg!r})")

    call_args_str = ", ".join(call_args)

    code = f"""
    (function() {{
        try {{
            var fn = new NativeFunction(ptr({address!r}), '{return_type}', {arg_types_js});
            var result = fn({call_args_str});
            send({{ success: true, result: result.toString() }});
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
        return {"status": "success", "address": address, "result": p["result"]}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def install_native_callback(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    address: str = Field(description="Address of the function to replace (hex string)."),
    return_type: str = Field(default="void", description="Return type: pointer, int, uint, long, ulong, int8, uint8, int16, uint16, int32, uint32, int64, uint64, float, double, bool, void."),
    arg_types: List[str] = Field(default=[], description="List of argument types (same options as return_type)."),
    replacement_code: str = Field(default="", description="Custom JavaScript code to execute in the callback. If empty, just logs arguments."),
) -> Dict[str, Any]:
    """Replace a native function with a callback using NativeCallback.

    The callback stays active and intercepts calls to the original function.
    Use get_session_messages to retrieve callback invocations.

    Returns:
        Status of callback installation.
    """
    if session_id not in _scripts:
        raise ValueError(f"Session '{session_id}' not found")

    session = _scripts[session_id]
    lock = _message_locks[session_id]

    arg_types_js = "[" + ", ".join([f"'{t}'" for t in arg_types]) + "]"
    cb_params = "(" + ", ".join([f"arg{i}" for i in range(len(arg_types))]) + ")"
    args_log_str = "[" + ", ".join([f"arg{i}.toString()" for i in range(len(arg_types))]) + "]"

    int_types = {"int", "uint", "long", "ulong", "int8", "uint8", "int16",
                 "uint16", "int32", "uint32", "int64", "uint64"}
    default_return = "0" if return_type in int_types else "null"

    if not replacement_code.strip():
        replacement_code = f"""
        send({{ event: 'native_callback_called', args: {args_log_str} }});
        return {default_return};
        """

    code = f"""
    (function() {{
        try {{
            var cb = new NativeCallback(function{cb_params} {{
                {replacement_code}
            }}, '{return_type}', {arg_types_js});
            Interceptor.replace(ptr({address!r}), cb);
            send({{ success: true, replaced: {address!r}, message: 'Native callback installed' }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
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
                _script_messages[session_id].append({"type": "native_callback_event", "payload": payload})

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
    if p.get("success"):
        return {"status": "success", "replaced_address": p["replaced"], "message": p["message"]}
    return {"status": "error", "error": p.get("error", "Unknown error")}
