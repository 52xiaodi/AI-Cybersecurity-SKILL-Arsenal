"""
Hooking, tracing and Stalker tools for Frida MCP.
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
def hook_function(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    address: str = Field(description="Address of the function to hook (hex string), or use module!export format."),
    log_args: bool = Field(default=True, description="Whether to log function arguments on each call."),
    log_retval: bool = Field(default=True, description="Whether to log the return value after each call."),
) -> Dict[str, Any]:
    """Install a persistent Interceptor hook on a function to trace calls, arguments and return values.

    The hook stays active. Use get_session_messages to retrieve captured calls.

    Returns:
        Status of hook installation.
    """
    if session_id not in _scripts:
        raise ValueError(f"Session '{session_id}' not found")

    session = _scripts[session_id]
    lock = _message_locks[session_id]
    log_args_js = "true" if log_args else "false"
    log_retval_js = "true" if log_retval else "false"

    code = f"""
    (function() {{
        var target;
        try {{
            target = ptr({address!r});
        }} catch(e) {{
            send({{ success: false, error: 'Invalid address: ' + e.toString() }});
            return;
        }}
        Interceptor.attach(target, {{
            onEnter: function(args) {{
                if ({log_args_js}) {{
                    this.logEntry = {{
                        event: 'call',
                        address: target.toString(),
                        args: [args[0].toString(), args[1].toString(), args[2].toString(), args[3].toString()]
                    }};
                }}
            }},
            onLeave: function(retval) {{
                var entry = this.logEntry || {{ event: 'call', address: target.toString() }};
                if ({log_retval_js}) {{ entry.retval = retval.toString(); }}
                send(entry);
            }}
        }});
        send({{ success: true, hooked: target.toString(), message: 'Hook installed. Use get_session_messages to retrieve calls.' }});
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
                _script_messages[session_id].append({"type": "hook_call", "payload": payload})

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
        return {"status": "success", "hooked_address": p["hooked"], "message": p["message"]}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def enumerate_threads(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
) -> Dict[str, Any]:
    """Enumerate all threads in the attached process.

    Returns:
        List of threads with id, state, and context information (pc, sp, etc).
    """
    code = """
    (function() {
        var threads = [];
        Process.enumerateThreads().forEach(function(t) {
            var ctx = t.context;
            threads.push({
                id: t.id,
                state: t.state,
                context: {
                    pc: ctx.pc.toString(),
                    sp: ctx.sp.toString()
                }
            });
        });
        send({ threads: threads });
    })();
    """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    return {"status": "success", "count": len(p["threads"]), "threads": p["threads"]}


@mcp.tool()
def get_thread_backtrace(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    thread_id: int = Field(description="The ID of the thread to get backtrace for."),
) -> Dict[str, Any]:
    """Get the backtrace (call stack) of a specific thread.

    Returns:
        List of stack frames with address and symbol name.
    """
    code = f"""
    (function() {{
        var frames = [];
        var thread = null;
        Process.enumerateThreads().forEach(function(t) {{
            if (t.id === {thread_id}) {{
                thread = t;
            }}
        }});
        if (thread === null) {{
            send({{ success: false, error: "Thread {thread_id} not found" }});
            return;
        }}
        try {{
            var backtrace = Thread.backtrace(thread.context, Backtracer.ACCURATE);
            backtrace.forEach(function(addr) {{
                var sym = DebugSymbol.fromAddress(addr);
                frames.push({{
                    address: addr.toString(),
                    symbolName: sym ? sym.name : "unknown"
                }});
            }});
            send({{ success: true, frames: frames }});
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
        return {"status": "success", "thread_id": thread_id, "frames": p["frames"]}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def stalker_trace_thread(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    thread_id: int = Field(description="The ID of the thread to trace."),
    duration_ms: int = Field(default=2000, description="Duration in milliseconds to trace the thread."),
) -> Dict[str, Any]:
    """Trace the execution of a specific thread using Stalker.

    Traces function calls and returns. The script runs for the specified duration
    and collects execution events. Use get_session_messages to retrieve events.

    Returns:
        Status of the stalker trace start.
    """
    if session_id not in _scripts:
        raise ValueError(f"Session '{session_id}' not found")

    session = _scripts[session_id]
    lock = _message_locks[session_id]

    code = f"""
    (function() {{
        try {{
            Stalker.follow({thread_id}, {{
                events: {{ call: true, ret: false, exec: false, block: false, compile: false }},
                onReceive: function(events) {{
                    var parsed = Stalker.parse(events, {{ stringify: true, annotate: true }});
                    send({{ events: parsed }});
                }}
            }});
            send({{ started: true, threadId: {thread_id} }});
            setTimeout(function() {{
                Stalker.unfollow({thread_id});
                send({{ stopped: true, threadId: {thread_id} }});
            }}, {duration_ms});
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
                _script_messages[session_id].append({"type": "stalker_event", "payload": payload})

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
        return {"status": "success", "thread_id": thread_id, "duration_ms": duration_ms,
                "message": "Stalker trace started. Use get_session_messages to retrieve events."}
    return {"status": "error", "error": p.get("error", "Unknown error")}
