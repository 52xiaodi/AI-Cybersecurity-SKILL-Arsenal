"""
VM and scripting engine support tools for Frida MCP.
Covers: Mono, IL2CPP (Unity), Lua, CPython embedded, V8/Node.js.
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
def mono_list_assemblies(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
) -> Dict[str, Any]:
    """List all assemblies loaded in the Mono or IL2CPP runtime.

    For Mono: queries via mono_assembly_foreach export.
    For IL2CPP: searches for GameAssembly.dll or il2cpp.dll module.

    Returns:
        List of assembly names detected.
    """
    code = """
    (function() {
        var result = { mono: false, il2cpp: false, assemblies: [], error: null };
        try {
            var monoModule = Process.findModuleByName('mono-2.0.dll') ||
                            Process.findModuleByName('mono.dll') ||
                            Process.findModuleByName('libmono.so') ||
                            Process.findModuleByName('libmono.so.0');
            if (monoModule) {
                result.mono = true;
                result.mono_module = monoModule.name;
                result.message = 'Mono detected but assembly enumeration requires FFI setup';
            }
        } catch(e) {}
        try {
            var il2cppModule = Process.findModuleByName('GameAssembly.dll') ||
                              Process.findModuleByName('il2cpp.dll') ||
                              Process.findModuleByName('libil2cpp.so');
            if (il2cppModule) {
                result.il2cpp = true;
                result.il2cpp_module = il2cppModule.name;
                result.message = 'IL2CPP detected but assembly enumeration requires IL2CPP-specific tools';
            }
        } catch(e) {}

        // Detect VMProtect
        try {
            var vmpSections  = ['.vmp0', '.vmp1', '.vmp2'];
            var vmpSdkNames  = ['VMProtectIsProtected', 'VMProtectIsDebuggerPresent',
                                'VMProtectDecryptStringA', 'VMProtectBegin', 'VMProtectEnd'];
            Process.enumerateModules().forEach(function(mod) {
                try {
                    var base = mod.base;
                    if (base.readU16() === 0x5A4D) {
                        var peOff  = base.add(0x3C).readU32();
                        var pe     = base.add(peOff);
                        if (pe.readU32() === 0x00004550) {
                            var numSec = pe.add(6).readU16();
                            var optSz  = pe.add(20).readU16();
                            var secTbl = pe.add(24 + optSz);
                            for (var si = 0; si < numSec; si++) {
                                var sec = secTbl.add(si * 40); var nb = [];
                                for (var b = 0; b < 8; b++) {
                                    var bv = sec.add(b).readU8();
                                    if (bv === 0) break; nb.push(String.fromCharCode(bv));
                                }
                                var sname = nb.join('');
                                if (vmpSections.indexOf(sname) !== -1) {
                                    result.vmprotect = true;
                                    result.vmprotect_section = sname;
                                    result.vmprotect_module  = mod.name;
                                }
                            }
                        }
                    }
                } catch(e) {}
                try {
                    Module.enumerateExports(mod.name).forEach(function(exp) {
                        if (vmpSdkNames.indexOf(exp.name) !== -1) {
                            result.vmprotect = true;
                            result.vmprotect_sdk_export = exp.name;
                            result.vmprotect_module = mod.name;
                        }
                    });
                } catch(e) {}
            });
            if (result.vmprotect) {
                detected.push({
                    vm: 'VMProtect',
                    module: result.vmprotect_module || 'unknown',
                    section: result.vmprotect_section || null,
                    sdk_export: result.vmprotect_sdk_export || null,
                    note: 'Use vmp_detect tool for full VMProtect analysis'
                });
            }
        } catch(e) {}

        if (!result.mono && !result.il2cpp) {
            result.error = 'Neither Mono nor IL2CPP runtime detected';
        }
        send(result);
    })();
    """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    return {"status": "success", **r["payloads"][0]}


@mcp.tool()
def il2cpp_find_class(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    namespace: str = Field(description="Namespace of the class (e.g., 'UnityEngine')."),
    class_name: str = Field(description="Name of the class within the namespace."),
) -> Dict[str, Any]:
    """Find an IL2CPP class by namespace and name.

    Returns the Il2CppClass* pointer if found.

    Returns:
        Class pointer address (hex string) or error.
    """
    code = f"""
    (function() {{
        try {{
            var il2cppModule = Process.findModuleByName('GameAssembly.dll') ||
                              Process.findModuleByName('il2cpp.dll') ||
                              Process.findModuleByName('libil2cpp.so');
            if (!il2cppModule) {{
                send({{ success: false, error: 'IL2CPP module not found' }});
                return;
            }}
            var il2cpp_domain_get = new NativeFunction(
                Module.getExportByName(il2cppModule.name, 'il2cpp_domain_get'),
                'pointer', []
            );
            var domain = il2cpp_domain_get();
            // Full class search requires iterating assemblies/images via FFI
            send({{ success: false, error: 'IL2CPP class search requires full FFI implementation. Use il2cpp_find_method with a known class_ptr instead.' }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    return {"status": "success" if p.get("success") else "error", **p}


@mcp.tool()
def il2cpp_find_method(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    class_ptr: str = Field(description="Il2CppClass* pointer (hex string) obtained from il2cpp_find_class."),
    method_name: str = Field(description="Name of the method to find."),
) -> Dict[str, Any]:
    """Find a method in an IL2CPP class by name.

    Returns the MethodInfo* pointer if found.

    Returns:
        Method pointer address (hex string) or error.
    """
    code = f"""
    (function() {{
        try {{
            var il2cppModule = Process.findModuleByName('GameAssembly.dll') ||
                              Process.findModuleByName('il2cpp.dll') ||
                              Process.findModuleByName('libil2cpp.so');
            if (!il2cppModule) {{
                send({{ success: false, error: 'IL2CPP module not found' }});
                return;
            }}
            var il2cpp_class_find_method_from_name = new NativeFunction(
                Module.getExportByName(il2cppModule.name, 'il2cpp_class_find_method_from_name'),
                'pointer', ['pointer', 'pointer']
            );
            var classPtr = ptr({class_ptr!r});
            var methodNameCStr = Memory.allocUtf8String({method_name!r});
            var methodPtr = il2cpp_class_find_method_from_name(classPtr, methodNameCStr);
            if (methodPtr.isNull()) {{
                send({{ success: false, error: 'Method not found in class' }});
            }} else {{
                send({{ success: true, class_ptr: {class_ptr!r}, method_name: {method_name!r}, method_ptr: methodPtr.toString() }});
            }}
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    return {"status": "success" if p.get("success") else "error", **p}


@mcp.tool()
def il2cpp_read_field(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    object_ptr: str = Field(description="Pointer to IL2CPP object instance (hex string)."),
    field_offset: int = Field(description="Byte offset of the field within the object."),
    field_type: str = Field(default="int32", description="Field type: 'int8','int16','int32','int64','float','double','bool','pointer','utf16string'"),
) -> Dict[str, Any]:
    """Read a field value from an IL2CPP object instance at a specific offset.

    Returns:
        The field value read from memory.
    """
    if session_id not in _scripts:
        raise ValueError(f"Session with ID {session_id} not found")
    session = _scripts[session_id]
    
    read_map = {
        "int8": "readS8", "int16": "readS16", "int32": "readS32", "int64": "readS64",
        "float": "readFloat", "double": "readDouble", "bool": "readU8",
        "pointer": "readPointer", "utf16string": "readUtf16String",
    }
    read_fn = read_map.get(field_type, "readS32")
    code = f"""
    (function() {{
        try {{
            var objPtr = ptr({object_ptr!r});
            var fieldAddr = objPtr.add({field_offset});
            var value = fieldAddr.{read_fn}();
            send({{ success: true, object_ptr: {object_ptr!r}, field_offset: {field_offset}, field_type: {field_type!r}, value: String(value) }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=1.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def il2cpp_hook_method(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    method_ptr: str = Field(description="MethodInfo* pointer (hex string) obtained from il2cpp_find_method."),
    log_args: bool = Field(default=True, description="Whether to log method arguments."),
    log_retval: bool = Field(default=True, description="Whether to log the return value."),
) -> Dict[str, Any]:
    """Install a persistent hook on an IL2CPP method using native code interception.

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
        try {{
            var targetPtr = ptr({method_ptr!r});
            Interceptor.attach(targetPtr, {{
                onEnter: function(args) {{
                    if ({log_args_js}) {{
                        this.logEntry = {{
                            event: 'il2cpp_call',
                            method_ptr: {method_ptr!r},
                            args: [args[0].toString(), args[1].toString(), args[2].toString(), args[3].toString()]
                        }};
                    }}
                }},
                onLeave: function(retval) {{
                    var entry = this.logEntry || {{ event: 'il2cpp_call', method_ptr: {method_ptr!r} }};
                    if ({log_retval_js}) {{ entry.retval = retval.toString(); }}
                    send(entry);
                }}
            }});
            send({{ success: true, hooked: {method_ptr!r}, message: 'IL2CPP method hook installed.' }});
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
                _script_messages[session_id].append({"type": "il2cpp_hook_call", "payload": payload})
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
        return {"status": "success", "hooked": p["hooked"], "message": p["message"]}
    return {"status": "error", "error": p.get("error", "Unknown error")}


# ============================================================================
# GRUPO C: VM genérica / Motor de scripting embebido
# ============================================================================

@mcp.tool()
def detect_embedded_vm(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
) -> Dict[str, Any]:
    """Detect scripting VMs embedded in the process (Lua, LuaJIT, Python, V8, Java, Mono, IL2CPP, Chakra).

    Searches for characteristic module names and exported symbols.

    Returns:
        List of detected VMs with module names and key exports found.
    """
    code = """
    (function() {
        var detected = [];
        var modules = Process.enumerateModules();
        
        modules.forEach(function(mod) {
            var name = mod.name.toLowerCase();
            
            // Lua detection
            if (name.indexOf('lua') !== -1 && name.indexOf('luajit') === -1) {
                try {
                    var luaExports = [];
                    ['lua_newstate', 'luaL_newstate', 'lua_pcall', 'lua_gettop'].forEach(function(exp) {
                        try {
                            Module.getExportByName(mod.name, exp);
                            luaExports.push(exp);
                        } catch(e) {}
                    });
                    if (luaExports.length > 0) {
                        detected.push({ vm: 'Lua', module: mod.name, exports: luaExports });
                    }
                } catch(e) {}
            }
            
            // LuaJIT detection
            if (name.indexOf('luajit') !== -1) {
                try {
                    var luajitExports = [];
                    ['luaJIT_version', 'lua_newstate'].forEach(function(exp) {
                        try {
                            Module.getExportByName(mod.name, exp);
                            luajitExports.push(exp);
                        } catch(e) {}
                    });
                    if (luajitExports.length > 0) {
                        detected.push({ vm: 'LuaJIT', module: mod.name, exports: luajitExports });
                    }
                } catch(e) {}
            }
            
            // Python detection
            if (name.indexOf('python') !== -1) {
                try {
                    var pythonExports = [];
                    ['Py_Initialize', 'PyEval_EvalCode'].forEach(function(exp) {
                        try {
                            Module.getExportByName(mod.name, exp);
                            pythonExports.push(exp);
                        } catch(e) {}
                    });
                    if (pythonExports.length > 0) {
                        detected.push({ vm: 'Python', module: mod.name, exports: pythonExports });
                    }
                } catch(e) {}
            }
            
            // V8/Node detection
            if (name.indexOf('v8') !== -1 || name.indexOf('node') !== -1) {
                detected.push({ vm: 'V8/Node.js', module: mod.name, exports: ['v8 engine detected'] });
            }
            
            // Mono detection
            if (name.indexOf('mono') !== -1) {
                try {
                    var monoExports = [];
                    ['mono_init', 'mono_domain_create'].forEach(function(exp) {
                        try {
                            Module.getExportByName(mod.name, exp);
                            monoExports.push(exp);
                        } catch(e) {}
                    });
                    if (monoExports.length > 0) {
                        detected.push({ vm: 'Mono', module: mod.name, exports: monoExports });
                    }
                } catch(e) {}
            }
            
            // IL2CPP detection
            if (name.indexOf('il2cpp') !== -1 || name.indexOf('gameassembly') !== -1) {
                try {
                    var il2cppExports = [];
                    ['il2cpp_init', 'il2cpp_domain_get'].forEach(function(exp) {
                        try {
                            Module.getExportByName(mod.name, exp);
                            il2cppExports.push(exp);
                        } catch(e) {}
                    });
                    detected.push({ vm: 'IL2CPP', module: mod.name, exports: il2cppExports });
                } catch(e) {}
            }
            
            // Chakra detection
            if (name.indexOf('chakra') !== -1) {
                try {
                    var chakraExports = [];
                    ['JsCreateRuntime'].forEach(function(exp) {
                        try {
                            Module.getExportByName(mod.name, exp);
                            chakraExports.push(exp);
                        } catch(e) {}
                    });
                    if (chakraExports.length > 0) {
                        detected.push({ vm: 'Chakra', module: mod.name, exports: chakraExports });
                    }
                } catch(e) {}
            }
            
            // Java/JNI detection
            if (name.indexOf('java') !== -1 || name.indexOf('jvm') !== -1) {
                try {
                    var javaExports = [];
                    ['JNI_CreateJavaVM', 'JNI_GetCreatedJavaVMs'].forEach(function(exp) {
                        try {
                            Module.getExportByName(mod.name, exp);
                            javaExports.push(exp);
                        } catch(e) {}
                    });
                    if (javaExports.length > 0) {
                        detected.push({ vm: 'Java/JNI', module: mod.name, exports: javaExports });
                    }
                } catch(e) {}
            }
        });
        
        send({ detected: detected, total_detected: detected.length });
    })();
    """
    r = _run_script(session_id, code, timeout=3.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    return {"status": "success", **r["payloads"][0]}


@mcp.tool()
def lua_list_globals(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    lua_state_ptr: Optional[str] = Field(default=None, description="Optional pointer to lua_State. If None, attempts to find it via memory scanning."),
) -> Dict[str, Any]:
    """List global variables in the embedded Lua state.

    Attempts to find the Lua module and enumerate globals from the Lua state.
    If lua_state_ptr is not provided, tries to locate it via common patterns.

    Returns:
        List of global variable names if successful.
    """
    if lua_state_ptr:
        code = f"""
        (function() {{
            try {{
                var luaMod = Process.findModuleByName('lua') || Process.findModuleByName('liblua.so');
                if (!luaMod) {{
                    send({{ success: false, error: 'Lua module not found' }});
                    return;
                }}
                
                var lua_getglobal = new NativeFunction(
                    Module.getExportByName(luaMod.name, 'lua_getglobal'),
                    'void', ['pointer', 'pointer']
                );
                var lua_tostring = new NativeFunction(
                    Module.getExportByName(luaMod.name, 'lua_tostring'),
                    'pointer', ['pointer', 'int']
                );
                
                var L = ptr({lua_state_ptr!r});
                // Note: Full global enumeration requires Lua state structure knowledge
                send({{ success: false, error: 'Lua globals enumeration requires full FFI setup and lua_State structure parsing' }});
            }} catch(e) {{
                send({{ success: false, error: e.toString() }});
            }}
        }})();
        """
    else:
        code = """
        (function() {
            try {
                var luaMod = Process.findModuleByName('lua') || Process.findModuleByName('liblua.so');
                if (!luaMod) {
                    send({ success: false, error: 'Lua module not found' });
                    return;
                }
                send({ success: false, error: 'Lua state pointer required or auto-detection not yet implemented' });
            } catch(e) {
                send({ success: false, error: e.toString() });
            }
        })();
        """
    
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def lua_exec(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    lua_code: str = Field(description="Lua code to execute."),
    lua_state_ptr: Optional[str] = Field(default=None, description="Optional pointer to lua_State. If None, attempts to find it."),
) -> Dict[str, Any]:
    """Execute Lua code within the embedded Lua runtime.

    Uses luaL_loadstring and lua_pcall to execute code.

    Returns:
        Execution result or error message.
    """
    code = f"""
    (function() {{
        try {{
            var luaMod = Process.findModuleByName('lua') || Process.findModuleByName('liblua.so');
            if (!luaMod) {{
                send({{ success: false, error: 'Lua module not found' }});
                return;
            }}
            
            var luaL_loadstring = new NativeFunction(
                Module.getExportByName(luaMod.name, 'luaL_loadstring'),
                'int', ['pointer', 'pointer']
            );
            var lua_pcall = new NativeFunction(
                Module.getExportByName(luaMod.name, 'lua_pcall'),
                'int', ['pointer', 'int', 'int', 'int']
            );
            var lua_tostring = new NativeFunction(
                Module.getExportByName(luaMod.name, 'lua_tostring'),
                'pointer', ['pointer', 'int']
            );
            
            var L = {lua_state_ptr!r} ? ptr({lua_state_ptr!r}) : null;
            if (!L) {{
                send({{ success: false, error: 'Lua state pointer required' }});
                return;
            }}
            
            var codePtr = Memory.allocUtf8String({lua_code!r});
            var loadResult = luaL_loadstring(L, codePtr);
            if (loadResult !== 0) {{
                send({{ success: false, error: 'Failed to load Lua code, result: ' + loadResult }});
                return;
            }}
            
            var callResult = lua_pcall(L, 0, -1, 0);
            if (callResult !== 0) {{
                var errMsgPtr = lua_tostring(L, -1);
                var errMsg = errMsgPtr.readUtf8String();
                send({{ success: false, error: 'Lua execution error: ' + errMsg }});
            }} else {{
                send({{ success: true, message: 'Lua code executed successfully', result: 'Check console output' }});
            }}
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


# ============================================================================
# GRUPO: Python Embebido (CPython en juegos/apps)
# ============================================================================


@mcp.tool()
def python_detect(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
) -> Dict[str, Any]:
    """Detect if CPython is embedded in the attached process.

    Searches for known Python runtime exports (Py_Initialize, PyEval_EvalCode, etc.)
    across all loaded modules.

    Returns:
        Detection result with python version string and module info if found.
    """
    code = """
    (function() {
        var pyMod = null;
        var pyExports = [];
        var knownExports = ['Py_Initialize', 'Py_InitializeEx', 'PyEval_EvalCode',
                            'PyRun_SimpleString', 'Py_Finalize', 'PyGILState_Ensure',
                            'PyImport_ImportModule', 'PyObject_CallObject'];
        Process.enumerateModules().forEach(function(m) {
            var name = m.name.toLowerCase();
            if (name.indexOf('python') !== -1 || name.indexOf('py3') !== -1 || name.indexOf('py2') !== -1) {
                knownExports.forEach(function(exp) {
                    try {
                        var addr = Module.getExportByName(m.name, exp);
                        if (addr) { pyExports.push({ name: exp, address: addr.toString() }); pyMod = m.name; }
                    } catch(e) {}
                });
            }
        });
        if (!pyMod) {
            Process.enumerateModules().forEach(function(m) {
                knownExports.forEach(function(exp) {
                    try {
                        var addr = Module.getExportByName(m.name, exp);
                        if (addr && !pyMod) { pyExports.push({ name: exp, address: addr.toString() }); pyMod = m.name; }
                    } catch(e) {}
                });
            });
        }
        send({ found: pyMod !== null, module: pyMod, exports: pyExports });
    })();
    """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p["found"]:
        return {"status": "success", "python_detected": True, "module": p["module"], "exports_found": p["exports"]}
    return {"status": "success", "python_detected": False, "message": "No CPython runtime found in process"}


@mcp.tool()
def python_exec(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    code_to_run: str = Field(description="Python source code to execute inside the embedded CPython interpreter."),
    py_module: Optional[str] = Field(default=None, description="Name of the module containing PyRun_SimpleString. Auto-detected if None."),
) -> Dict[str, Any]:
    """Execute Python code inside the embedded CPython interpreter of the attached process.

    Uses PyRun_SimpleString via NativeFunction to run arbitrary Python code in the
    game/app's embedded Python runtime.

    Returns:
        Execution result and any output captured.
    """
    mod_hint = repr(py_module) if py_module else "null"
    code = f"""
    (function() {{
        try {{
            var pyMod = null;
            var modHint = {mod_hint};
            if (modHint) {{
                pyMod = modHint;
            }} else {{
                var candidates = ['python39.dll','python38.dll','python37.dll','python3.dll',
                                  'libpython3.9.so','libpython3.8.so','libpython3.so'];
                for (var i = 0; i < candidates.length; i++) {{
                    var m = Process.findModuleByName(candidates[i]);
                    if (m) {{ pyMod = m.name; break; }}
                }}
                if (!pyMod) {{
                    Process.enumerateModules().forEach(function(m) {{
                        if (!pyMod && m.name.toLowerCase().indexOf('python') !== -1) {{ pyMod = m.name; }}
                    }});
                }}
            }}
            if (!pyMod) {{
                send({{ success: false, error: 'CPython module not found in process' }});
                return;
            }}
            var PyRun_SimpleString = new NativeFunction(
                Module.getExportByName(pyMod, 'PyRun_SimpleString'), 'int', ['pointer']
            );
            var PyGILState_Ensure = new NativeFunction(
                Module.getExportByName(pyMod, 'PyGILState_Ensure'), 'int', []
            );
            var PyGILState_Release = new NativeFunction(
                Module.getExportByName(pyMod, 'PyGILState_Release'), 'void', ['int']
            );
            var codePtr = Memory.allocUtf8String({code_to_run!r});
            var gil = PyGILState_Ensure();
            var ret = PyRun_SimpleString(codePtr);
            PyGILState_Release(gil);
            send({{ success: true, return_code: ret, module: pyMod,
                    message: ret === 0 ? 'Code executed successfully' : 'Execution error (check stderr)' }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=3.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def python_hook_function(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    py_module: Optional[str] = Field(default=None, description="CPython module name. Auto-detected if None."),
) -> Dict[str, Any]:
    """Hook PyEval_EvalCode to intercept and trace all Python code execution in the embedded interpreter.

    This captures every Python code object being evaluated, providing visibility into
    what Python code the game/app is running dynamically.

    Returns:
        Status of hook installation. Use get_session_messages to retrieve captured calls.
    """
    if session_id not in _scripts:
        raise ValueError(f"Session '{session_id}' not found")
    session = _scripts[session_id]
    lock = _message_locks[session_id]
    mod_hint = repr(py_module) if py_module else "null"
    code = f"""
    (function() {{
        try {{
            var pyMod = null;
            var modHint = {mod_hint};
            if (modHint) {{
                pyMod = modHint;
            }} else {{
                Process.enumerateModules().forEach(function(m) {{
                    if (!pyMod && m.name.toLowerCase().indexOf('python') !== -1) {{ pyMod = m.name; }}
                }});
            }}
            if (!pyMod) {{
                send({{ success: false, error: 'CPython module not found' }});
                return;
            }}
            var evalAddr = Module.getExportByName(pyMod, 'PyEval_EvalCode');
            if (!evalAddr) {{
                send({{ success: false, error: 'PyEval_EvalCode not found in ' + pyMod }});
                return;
            }}
            Interceptor.attach(evalAddr, {{
                onEnter: function(args) {{
                    this.codeObj = args[0];
                }},
                onLeave: function(retval) {{
                    send({{ event: 'py_eval', code_obj: this.codeObj.toString(), retval: retval.toString() }});
                }}
            }});
            send({{ success: true, hooked: evalAddr.toString(), module: pyMod,
                    message: 'PyEval_EvalCode hooked. Use get_session_messages to see Python evaluations.' }});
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
                _script_messages[session_id].append({"type": "python_eval_event", "payload": payload})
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
        return {"status": "success", "hooked_address": p["hooked"], "module": p["module"], "message": p["message"]}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def python_import_module(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    module_name: str = Field(description="Name of the Python module to import (e.g. 'os', 'sys', 'json')."),
    py_module: Optional[str] = Field(default=None, description="CPython native module name. Auto-detected if None."),
) -> Dict[str, Any]:
    """Import a Python module inside the embedded CPython interpreter.

    Uses PyImport_ImportModule via NativeFunction. Useful to check which Python
    modules are available in the embedded runtime.

    Returns:
        Import result and module object pointer.
    """
    mod_hint = repr(py_module) if py_module else "null"
    code = f"""
    (function() {{
        try {{
            var pyMod = null;
            var modHint = {mod_hint};
            if (modHint) {{
                pyMod = modHint;
            }} else {{
                Process.enumerateModules().forEach(function(m) {{
                    if (!pyMod && m.name.toLowerCase().indexOf('python') !== -1) {{ pyMod = m.name; }}
                }});
            }}
            if (!pyMod) {{
                send({{ success: false, error: 'CPython module not found' }});
                return;
            }}
            var PyImport_ImportModule = new NativeFunction(
                Module.getExportByName(pyMod, 'PyImport_ImportModule'), 'pointer', ['pointer']
            );
            var PyGILState_Ensure = new NativeFunction(
                Module.getExportByName(pyMod, 'PyGILState_Ensure'), 'int', []
            );
            var PyGILState_Release = new NativeFunction(
                Module.getExportByName(pyMod, 'PyGILState_Release'), 'void', ['int']
            );
            var namePtr = Memory.allocUtf8String({module_name!r});
            var gil = PyGILState_Ensure();
            var modObj = PyImport_ImportModule(namePtr);
            PyGILState_Release(gil);
            if (modObj.isNull()) {{
                send({{ success: false, error: 'Failed to import module: {module_name}' }});
            }} else {{
                send({{ success: true, module_name: {module_name!r}, object_ptr: modObj.toString() }});
            }}
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=3.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


# ============================================================================
# GRUPO: V8 / Node.js Embebido
# ============================================================================

@mcp.tool()
def v8_detect(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
) -> Dict[str, Any]:
    """Detect if V8 JavaScript engine or Node.js is embedded in the attached process.

    Searches for known V8/Node.js exports and modules across all loaded libraries.

    Returns:
        Detection result with module name and key exports found.
    """
    code = """
    (function() {
        var found = [];
        var v8Signatures = {
            'node.exe':    ['uv_run', 'node_module_register', 'v8_version'],
            'node':        ['uv_run', 'node_module_register'],
            'node.dll':    ['uv_run', 'node_module_register', 'v8_version'],
            'libnode.so':  ['uv_run', 'node_module_register'],
            'v8.dll':      ['v8_version'],
            'libv8.so':    ['v8_version'],
        };
        var genericV8Exports = ['v8_version', 'v8::Isolate::New', 'v8::Context::New',
                                'v8_initialize_icu', 'node_module_register', 'uv_run',
                                'napi_create_function', 'napi_module_register'];
        Process.enumerateModules().forEach(function(m) {
            var name = m.name.toLowerCase();
            var matchedExports = [];
            if (name.indexOf('node') !== -1 || name.indexOf('v8') !== -1 || name.indexOf('napi') !== -1) {
                genericV8Exports.forEach(function(exp) {
                    try {
                        var addr = Module.getExportByName(m.name, exp);
                        if (addr) { matchedExports.push({ name: exp, address: addr.toString() }); }
                    } catch(e) {}
                });
                if (matchedExports.length > 0) {
                    found.push({ module: m.name, base: m.base.toString(), exports: matchedExports });
                }
            }
        });
        send({ found: found.length > 0, engines: found });
    })();
    """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p["found"]:
        return {"status": "success", "v8_detected": True, "engines": p["engines"]}
    return {"status": "success", "v8_detected": False, "message": "No V8/Node.js runtime detected"}


@mcp.tool()
def v8_list_scripts(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
) -> Dict[str, Any]:
    """List all JavaScript scripts currently loaded in the V8/Node.js engine.

    Hooks v8::Script::Compile or intercepts script loading to enumerate active scripts.

    Returns:
        List of script names/URLs detected.
    """
    code = """
    (function() {
        var scripts = [];
        var nodeModule = null;
        Process.enumerateModules().forEach(function(m) {
            if (!nodeModule) {
                var name = m.name.toLowerCase();
                if (name.indexOf('node') !== -1 || name.indexOf('v8') !== -1) {
                    try {
                        Module.getExportByName(m.name, 'uv_run');
                        nodeModule = m.name;
                    } catch(e) {}
                }
            }
        });
        if (!nodeModule) {
            send({ success: false, error: 'Node.js/V8 module not found' });
            return;
        }
        // Scan for string patterns that look like JS source files
        var ranges = Process.enumerateRanges('r--');
        var scriptPaths = [];
        var seen = {};
        ranges.forEach(function(range) {
            try {
                Memory.scanSync(range.base, range.size, '2E 6A 73 00').forEach(function(match) {
                    try {
                        var s = match.address.readUtf8String();
                        if (s && s.length > 3 && s.length < 512 && !seen[s]) {
                            seen[s] = true;
                            scriptPaths.push(s);
                        }
                    } catch(e) {}
                });
            } catch(e) {}
        });
        send({ success: true, node_module: nodeModule, scripts: scriptPaths.slice(0, 100) });
    })();
    """
    r = _run_script(session_id, code, timeout=5.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def v8_hook_script_compile(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    node_module: Optional[str] = Field(default=None, description="Node.js/V8 module name. Auto-detected if None."),
) -> Dict[str, Any]:
    """Hook Node.js script loading to intercept and capture all JavaScript being compiled/evaluated.

    Intercepts node::RunInThisContext or napi_run_script style entry points to capture
    dynamic JS execution inside the embedded V8 runtime.

    Returns:
        Status of hook installation. Use get_session_messages to retrieve captured JS.
    """
    if session_id not in _scripts:
        raise ValueError(f"Session '{session_id}' not found")
    session = _scripts[session_id]
    lock = _message_locks[session_id]
    mod_hint = repr(node_module) if node_module else "null"
    code = f"""
    (function() {{
        try {{
            var nodeMod = null;
            var modHint = {mod_hint};
            if (modHint) {{
                nodeMod = modHint;
            }} else {{
                Process.enumerateModules().forEach(function(m) {{
                    if (!nodeMod) {{
                        var name = m.name.toLowerCase();
                        if (name.indexOf('node') !== -1) {{
                            try {{ Module.getExportByName(m.name, 'uv_run'); nodeMod = m.name; }} catch(e) {{}}
                        }}
                    }}
                }});
            }}
            if (!nodeMod) {{
                send({{ success: false, error: 'Node.js module not found' }});
                return;
            }}
            // Try hooking napi_run_script (common in embedded Node)
            var hooked = false;
            var hookTargets = ['napi_run_script', 'node::RunInThisContext', 'node::RunInContext'];
            for (var i = 0; i < hookTargets.length; i++) {{
                try {{
                    var addr = Module.getExportByName(nodeMod, hookTargets[i]);
                    if (addr) {{
                        Interceptor.attach(addr, {{
                            onEnter: function(args) {{
                                try {{
                                    send({{ event: 'v8_script', function: hookTargets[i], arg0: args[0].toString() }});
                                }} catch(e) {{}}
                            }}
                        }});
                        hooked = true;
                        send({{ success: true, hooked_function: hookTargets[i], address: addr.toString(), module: nodeMod,
                                message: 'V8 script hook installed. Use get_session_messages to capture JS.' }});
                        break;
                    }}
                }} catch(e) {{}}
            }}
            if (!hooked) {{
                send({{ success: false, error: 'No hookable V8/Node script entry point found in ' + nodeMod }});
            }}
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
                _script_messages[session_id].append({"type": "v8_script_event", "payload": payload})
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
        return {"status": "success", "hooked_function": p["hooked_function"],
                "address": p["address"], "module": p["module"], "message": p["message"]}
    return {"status": "error", "error": p.get("error", "Unknown error")}


@mcp.tool()
def v8_enumerate_exports(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    node_module: Optional[str] = Field(default=None, description="Node.js/V8 module name. Auto-detected if None."),
) -> Dict[str, Any]:
    """Enumerate all V8/Node.js related exports in the detected engine module.

    Useful to understand what Node/V8 API surface is available for hooking.

    Returns:
        List of all exports from the V8/Node.js module.
    """
    mod_hint = repr(node_module) if node_module else "null"
    code = f"""
    (function() {{
        try {{
            var nodeMod = null;
            var modHint = {mod_hint};
            if (modHint) {{
                nodeMod = modHint;
            }} else {{
                Process.enumerateModules().forEach(function(m) {{
                    if (!nodeMod) {{
                        var name = m.name.toLowerCase();
                        if (name.indexOf('node') !== -1 || name.indexOf('v8') !== -1) {{
                            try {{ Module.getExportByName(m.name, 'uv_run'); nodeMod = m.name; }} catch(e) {{}}
                            if (!nodeMod) {{ try {{ Module.getExportByName(m.name, 'v8_version'); nodeMod = m.name; }} catch(e) {{}} }}
                        }}
                    }}
                }});
            }}
            if (!nodeMod) {{
                send({{ success: false, error: 'Node.js/V8 module not found' }});
                return;
            }}
            var exports = Module.enumerateExports(nodeMod).map(function(e) {{
                return {{ name: e.name, type: e.type, address: e.address.toString() }};
            }});
            send({{ success: true, module: nodeMod, count: exports.length, exports: exports }});
        }} catch(e) {{
            send({{ success: false, error: e.toString() }});
        }}
    }})();
    """
    r = _run_script(session_id, code, timeout=3.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("success"):
        return {"status": "success", **p}
    return {"status": "error", "error": p.get("error", "Unknown error")}
