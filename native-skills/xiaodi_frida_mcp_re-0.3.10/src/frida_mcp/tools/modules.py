"""
Module and symbol analysis tools for Frida MCP.
"""
from typing import Dict, List, Optional, Any
from pydantic import Field
from ..server import mcp, _run_script


@mcp.tool()
def list_modules(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
) -> Dict[str, Any]:
    """List all loaded modules/libraries in the attached process.

    Returns:
        A list of modules with name, base address, size and path.
    """
    code = """
    (function() {
        var mods = [];
        Process.enumerateModules().forEach(function(m) {
            mods.push({ name: m.name, base: m.base.toString(), size: m.size, path: m.path });
        });
        send({ modules: mods });
    })();
    """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    return {"status": "success", "count": len(p["modules"]), "modules": p["modules"]}


@mcp.tool()
def find_module_by_name(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    module_name: str = Field(description="Name of the module to find (case-insensitive, partial match allowed)."),
) -> Dict[str, Any]:
    """Find a specific module by name in the attached process.

    Returns:
        Module details: name, base address, size, path.
    """
    code = f"""
    (function() {{
        var found = null;
        var search = {module_name!r}.toLowerCase();
        Process.enumerateModules().forEach(function(m) {{
            if (!found && m.name.toLowerCase().indexOf(search) !== -1) {{
                found = {{ name: m.name, base: m.base.toString(), size: m.size, path: m.path }};
            }}
        }});
        send({{ found: found }});
    }})();
    """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    if p["found"]:
        return {"status": "success", "module": p["found"]}
    return {"status": "not_found", "error": f"Module '{module_name}' not found"}


@mcp.tool()
def list_exports(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    module_name: str = Field(description="Exact name of the module whose exports to list."),
) -> Dict[str, Any]:
    """List all exported symbols of a module in the attached process.

    Returns:
        A list of exports with name, type and address.
    """
    code = f"""
    (function() {{
        var exports = [];
        Module.enumerateExports({module_name!r}).forEach(function(e) {{
            exports.push({{ name: e.name, type: e.type, address: e.address.toString() }});
        }});
        send({{ exports: exports }});
    }})();
    """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    return {"status": "success", "module": module_name, "count": len(p["exports"]), "exports": p["exports"]}


@mcp.tool()
def list_imports(
    session_id: str = Field(description="The session ID obtained from create_interactive_session."),
    module_name: str = Field(description="Exact name of the module whose imports to list."),
) -> Dict[str, Any]:
    """List all imported symbols of a module in the attached process.

    Returns:
        A list of imports with name, type, module and address.
    """
    code = f"""
    (function() {{
        var imports = [];
        Module.enumerateImports({module_name!r}).forEach(function(i) {{
            imports.push({{ name: i.name, type: i.type, module: i.module, address: i.address ? i.address.toString() : null }});
        }});
        send({{ imports: imports }});
    }})();
    """
    r = _run_script(session_id, code, timeout=2.0)
    if r["timed_out"] or not r["payloads"]:
        return {"status": "error", "error": "No response from script (timed out)"}
    p = r["payloads"][0]
    if p.get("__frida_error__"):
        return {"status": "error", "error": p["description"]}
    return {"status": "success", "module": module_name, "count": len(p["imports"]), "imports": p["imports"]}
