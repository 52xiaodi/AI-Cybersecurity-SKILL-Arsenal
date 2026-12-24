"""
Frida MCP Server - Shared state and FastMCP instance.
"""
import threading
import time
from typing import Any, Callable, Dict, Optional
from mcp.server.fastmcp import FastMCP

# The main MCP server instance
mcp = FastMCP("Frida")

# Global state for session management
_scripts: dict = {}                  # session_id -> frida Session object
_script_messages: dict = {}          # session_id -> list of messages
_message_locks: dict = {}            # session_id -> threading.Lock
global_persistent_scripts: dict = {} # session_id -> list of persistent Script objects


def _run_script(
    session_id: str,
    code: str,
    timeout: float = 0.5,
    on_message: Optional[Callable] = None,
) -> Dict[str, Any]:
    """Helper: create, load, wait and unload a transient Frida script.

    Replaces the repetitive ``time.sleep`` pattern used throughout all tool
    modules.  Uses a ``threading.Event`` so the wait ends as soon as the
    script sends its first ``send()`` payload instead of always waiting the
    full *timeout* seconds.

    Args:
        session_id: Active session key inside ``_scripts``.
        code: JavaScript source to execute inside the target process.
        timeout: Maximum seconds to wait for the first response (default 0.5).
        on_message: Optional extra callback invoked for every raw Frida message
                    (before the default collection logic).  Receives
                    ``(message, data)`` exactly like Frida's native API.

    Returns:
        ``{"payloads": [...], "timed_out": bool}`` – *payloads* is a list of
        every ``send()`` payload received; *timed_out* is ``True`` when no
        payload arrived before the deadline.
    """
    if session_id not in _scripts:
        raise ValueError(f"Session with ID {session_id!r} not found")

    session = _scripts[session_id]
    payloads: list = []
    done = threading.Event()

    def _on_msg(message, data):
        if on_message is not None:
            on_message(message, data)
        if message["type"] == "send":
            payloads.append(message["payload"])
            done.set()
        elif message["type"] == "error":
            payloads.append({"__frida_error__": True, "description": message.get("description", ""), "details": message})
            done.set()

    script = session.create_script(code)
    script.on("message", _on_msg)
    script.load()
    done.wait(timeout=timeout)
    script.unload()

    return {"payloads": payloads, "timed_out": not done.is_set()}


def _run_persistent_script(
    session_id: str,
    code: str,
    on_init_message: Callable,
    on_event_message: Callable,
    init_timeout: float = 0.5,
) -> object:
    """Helper: create and load a *persistent* Frida script (hooks, Stalker…).

    The script is stored in ``global_persistent_scripts`` and NOT unloaded.
    Two callbacks are provided:
    - ``on_init_message(payload)``: called for the initial confirmation send().
    - ``on_event_message(payload)``: called for every subsequent send() (events).

    Args:
        session_id: Active session key.
        code: JavaScript source.
        on_init_message: Callback for the first confirmation message.
        on_event_message: Callback for runtime event messages.
        init_timeout: Seconds to wait for the initial confirmation.

    Returns:
        The loaded ``frida.Script`` object.
    """
    if session_id not in _scripts:
        raise ValueError(f"Session with ID {session_id!r} not found")

    session = _scripts[session_id]
    lock = _message_locks[session_id]
    confirmed = threading.Event()

    def _on_msg(message, data):
        if message["type"] != "send":
            return
        payload = message["payload"]
        if not confirmed.is_set():
            confirmed.set()
            on_init_message(payload)
        else:
            on_event_message(payload)

    script = session.create_script(code)
    script.on("message", _on_msg)

    if session_id not in global_persistent_scripts:
        global_persistent_scripts[session_id] = []
    global_persistent_scripts[session_id].append(script)

    script.load()
    confirmed.wait(timeout=init_timeout)
    return script
