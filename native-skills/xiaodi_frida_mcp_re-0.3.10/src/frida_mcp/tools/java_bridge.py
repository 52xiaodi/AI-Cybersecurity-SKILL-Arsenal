"""
Java / Android bridge tools for Frida MCP.
Supports Java.perform, class enumeration, method hooking, field access.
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


def _java_result(r: dict, ok_key: str = "success") -> Dict[str, Any]:
    """Shared helper to unwrap _run_script results for Java tools."""
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    if p.get("success"):
        return {"status": "success", **{k: v for k, v in p.items() if k != "success"}}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def java_list_classes(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    filter: Optional[str] = Field(default=None, description="Optional filter string to match class names (case-insensitive substring)."),
) -> Dict[str, Any]:
    """List all loaded Java classes in the attached process, optionally filtered by name.

    Requires Java to be available in the target process (Android/JVM).

    Returns:
        List of fully qualified class names.
    """
    filter_js = filter.lower() if filter else None
    code = f"""
    (function() {{
        if (!Java.available) {{
            send({{ success: false, error: 'Java not available in this process' }});
            return;
        }}
        Java.perform(function() {{
            var classes = [];
            Java.enumerateLoadedClasses({{
                onMatch: function(name) {{
                    var f = {filter_js!r};
                    if (!f || name.toLowerCase().indexOf(f) !== -1) {{
                        classes.push(name);
                    }}
                }},
                onComplete: function() {{
                    send({{ success: true, classes: classes }});
                }}
            }});
        }});
    }})();
    """
    r = _run_script(session_id, code, timeout=5.0)
    res = _java_result(r)
    if res["status"] == "success":
        classes = r["payloads"][0].get("classes", [])
        return {"status": "success", "filter": filter, "count": len(classes), "classes": classes}
    return res


@mcp.tool()
def java_list_methods(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    class_name: str = Field(description="Fully qualified Java class name (e.g. 'java.lang.String')."),
) -> Dict[str, Any]:
    """List all methods of a Java class with their signatures.

    Returns:
        List of methods with name, signature, and return type.
    """
    code = f"""
    (function() {{
        if (!Java.available) {{
            send({{ success: false, error: 'Java not available in this process' }});
            return;
        }}
        Java.perform(function() {{
            try {{
                var cls = Java.use({class_name!r});
                var methods = [];
                var methodsArray = cls.class.getDeclaredMethods();
                for (var i = 0; i < methodsArray.length; i++) {{
                    var m = methodsArray[i];
                    methods.push({{
                        name: m.getName(),
                        signature: m.toString(),
                        returnType: m.getReturnType().getName()
                    }});
                }}
                send({{ success: true, class: {class_name!r}, count: methods.length, methods: methods }});
            }} catch(e) {{
                send({{ success: false, error: e.toString() }});
            }}
        }});
    }})();
    """
    r = _run_script(session_id, code, timeout=3.0)
    return _java_result(r)


@mcp.tool()
def java_hook_method(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    class_name: str = Field(description="Fully qualified Java class name (e.g. 'com.example.MyClass')."),
    method_name: str = Field(description="Name of the method to hook (without signature)."),
    log_args: bool = Field(default=True, description="Whether to log method arguments."),
    log_retval: bool = Field(default=True, description="Whether to log the return value."),
) -> Dict[str, Any]:
    """Install a persistent hook on a Java method to trace calls, arguments and return values.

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
        if (!Java.available) {{
            send({{ success: false, error: 'Java not available in this process' }});
            return;
        }}
        Java.perform(function() {{
            try {{
                var cls = Java.use({class_name!r});
                var methodName = {method_name!r};
                var overloads = cls[methodName].overloads;
                overloads.forEach(function(overload) {{
                    overload.implementation = function() {{
                        var entry = {{
                            event: 'java_call',
                            class: {class_name!r},
                            method: methodName,
                            signature: overload.toString()
                        }};
                        if ({log_args_js}) {{
                            var args = Array.prototype.slice.call(arguments);
                            entry.args = args.map(function(a) {{ return String(a); }});
                        }}
                        var retval = overload.call(this);
                        if ({log_retval_js}) {{
                            entry.retval = String(retval);
                        }}
                        send(entry);
                        return retval;
                    }};
                }});
                send({{ success: true, hooked: {class_name!r} + '.' + methodName, message: 'Java method hook installed.' }});
            }} catch(e) {{
                send({{ success: false, error: e.toString() }});
            }}
        }});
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
                _script_messages[session_id].append({"type": "java_hook_call", "payload": payload})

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
        return {"status": "success", "hooked": p["hooked"], "message": p["message"]}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def java_get_field_value(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    class_name: str = Field(description="Fully qualified Java class name."),
    field_name: str = Field(description="Name of the field to read."),
    instance_ptr: Optional[str] = Field(default=None, description="Optional instance pointer (hex string) for instance fields. If None, reads static field."),
) -> Dict[str, Any]:
    """Get the value of a Java field (static or instance).

    Returns:
        The field value as a string representation.
    """
    code = f"""
    (function() {{
        if (!Java.available) {{
            send({{ success: false, error: 'Java not available in this process' }});
            return;
        }}
        Java.perform(function() {{
            try {{
                var cls = Java.use({class_name!r});
                var value;
                var instance_ptr = {instance_ptr!r};
                if (instance_ptr) {{
                    var instance = Java.cast(ptr(instance_ptr), cls);
                    value = instance.{field_name}.value;
                }} else {{
                    value = cls.{field_name}.value;
                }}
                send({{ success: true, class: {class_name!r}, field: {field_name!r}, value: String(value) }});
            }} catch(e) {{
                send({{ success: false, error: e.toString() }});
            }}
        }});
    }})();
    """
    r = _run_script(session_id, code, timeout=2.0)
    return _java_result(r)


@mcp.tool()
def java_set_field_value(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    class_name: str = Field(description="Fully qualified Java class name."),
    field_name: str = Field(description="Name of the field to set."),
    value: str = Field(description="New value for the field (will be converted to appropriate type)."),
    instance_ptr: Optional[str] = Field(default=None, description="Optional instance pointer (hex string) for instance fields. If None, sets static field."),
) -> Dict[str, Any]:
    """Set the value of a Java field (static or instance).

    Returns:
        Status of the operation.
    """
    code = f"""
    (function() {{
        if (!Java.available) {{
            send({{ success: false, error: 'Java not available in this process' }});
            return;
        }}
        Java.perform(function() {{
            try {{
                var cls = Java.use({class_name!r});
                var value = {value!r};
                var instance_ptr = {instance_ptr!r};
                if (instance_ptr) {{
                    var instance = Java.cast(ptr(instance_ptr), cls);
                    instance.{field_name}.value = value;
                }} else {{
                    cls.{field_name}.value = value;
                }}
                send({{ success: true, class: {class_name!r}, field: {field_name!r}, value_set: value }});
            }} catch(e) {{
                send({{ success: false, error: e.toString() }});
            }}
        }});
    }})();
    """
    r = _run_script(session_id, code, timeout=2.0)
    return _java_result(r)


@mcp.tool()
def java_call_method(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    class_name: str = Field(description="Fully qualified Java class name."),
    method_name: str = Field(description="Name of the method to call."),
    args: List[str] = Field(default_factory=list, description="Optional arguments to pass to the method."),
    instance_ptr: Optional[str] = Field(default=None, description="Optional instance pointer (hex string) for instance methods. If None, calls static method."),
) -> Dict[str, Any]:
    """Call a Java method (static or instance) and return the result.

    Returns:
        The return value of the method as a string.
    """
    args_js = ", ".join([f"{arg!r}" for arg in args])
    code = f"""
    (function() {{
        if (!Java.available) {{
            send({{ success: false, error: 'Java not available in this process' }});
            return;
        }}
        Java.perform(function() {{
            try {{
                var cls = Java.use({class_name!r});
                var result;
                var instance_ptr = {instance_ptr!r};
                if (instance_ptr) {{
                    var instance = Java.cast(ptr(instance_ptr), cls);
                    result = instance.{method_name}({args_js});
                }} else {{
                    result = cls.{method_name}({args_js});
                }}
                send({{ success: true, class: {class_name!r}, method: {method_name!r}, result: String(result) }});
            }} catch(e) {{
                send({{ success: false, error: e.toString() }});
            }}
        }});
    }})();
    """
    r = _run_script(session_id, code, timeout=3.0)
    return _java_result(r)
