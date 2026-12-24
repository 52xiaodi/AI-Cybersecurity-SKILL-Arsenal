"""
Process and device management tools for Frida MCP.
"""
import frida
import time
from typing import Dict, List, Optional, Any
from pydantic import Field
from ..server import mcp, _scripts, _script_messages, _message_locks, global_persistent_scripts

@mcp.tool()
def enumerate_processes(
    device_id: Optional[str] = Field(default=None, description="Optional ID of the device to enumerate processes from. Uses USB device if not specified.")
) -> List[Dict[str, Any]]:
    """List all processes running on the system.
    
    Returns:
        A list of process information dictionaries containing:
        - pid: Process ID
        - name: Process name
    """
    if device_id:
        device = frida.get_device(device_id)
    else:
        device = frida.get_usb_device()
    processes = device.enumerate_processes()
    return [{"pid": process.pid, "name": process.name} for process in processes]


@mcp.tool()
def enumerate_devices() -> List[Dict[str, Any]]:
    """List all devices connected to the system.
    
    Returns:
        A list of device information dictionaries containing:
        - id: Device ID
        - name: Device name
        - type: Device type
    """
    devices = frida.enumerate_devices()
    return [
        {
            "id": device.id,
            "name": device.name,
            "type": device.type,
        }
        for device in devices
    ]


@mcp.tool()
def get_device(device_id: str = Field(description="The ID of the device to get")) -> Dict[str, Any]:
    """Get a device by its ID.
    
    Returns:
        Information about the device
    """
    try:
        device = frida.get_device(device_id)
        return {
            "id": device.id,
            "name": device.name,
            "type": device.type,
        }
    except frida.InvalidArgumentError:
        raise ValueError(f"Device with ID {device_id} not found")


@mcp.tool()
def get_usb_device() -> Dict[str, Any]:
    """Get the USB device connected to the system.
    
    Returns:
        Information about the USB device
    """
    try:
        device = frida.get_usb_device()
        return {
            "id": device.id,
            "name": device.name,
            "type": device.type,
        }
    except frida.InvalidArgumentError:
        raise ValueError("No USB device found")


@mcp.tool()
def get_local_device() -> Dict[str, Any]:
    """Get the local device.
    
    Returns:
        Information about the local device
    """
    try:
        device = frida.get_local_device()
        return {
            "id": device.id,
            "name": device.name,
            "type": device.type,
        }
    except frida.InvalidArgumentError: # Or other relevant Frida exceptions
        raise ValueError("No local device found or error accessing it.")


@mcp.tool()
def get_process_by_name(name: str = Field(description="The name (or part of the name) of the process to find. Case-insensitive."),
                       device_id: Optional[str] = Field(default=None, description="Optional ID of the device to search the process on. Uses USB device if not specified.")) -> dict:
    """Find a process by name."""
    if device_id:
        device = frida.get_device(device_id)
    else:
        device = frida.get_usb_device()
    for proc in device.enumerate_processes():
        if name.lower() in proc.name.lower():
            return {"pid": proc.pid, "name": proc.name, "found": True}
    return {"found": False, "error": f"Process '{name}' not found"}


@mcp.tool()
def attach_to_process(
    pid: int = Field(description="The ID of the process to attach to."),
    device_id: Optional[str] = Field(default=None, description="Optional ID of the device where the process is running. Uses USB device if not specified.")
) -> dict:
    """Attach to a process by ID."""
    try:
        if device_id:
            device = frida.get_device(device_id)
        else:
            device = frida.get_usb_device()
        session = device.attach(pid)
        return {
            "pid": pid,
            "success": True,
            "is_detached": False  # New session is not detached
        }
    except Exception as e:
        return {"success": False, "error": str(e)}

@mcp.tool()
def spawn_process(
    program: str = Field(description="The program or application identifier to spawn."), 
    args: Optional[List[str]] = Field(default=None, description="Optional list of arguments for the program."), 
    device_id: Optional[str] = Field(default=None, description="Optional ID of the device where the program should be spawned. Uses USB device if not specified.")
) -> Dict[str, Any]:
    """Spawn a program.
    
    Returns:
        Information about the spawned process
    """
    try:
        if device_id:
            device = frida.get_device(device_id)
        else:
            device = frida.get_usb_device()
            
        pid = device.spawn(program, args=args or [])
        
        return {"pid": pid}
    except Exception as e:
        raise ValueError(f"Failed to spawn {program}: {str(e)}")


@mcp.tool()
def resume_process(
    pid: int = Field(description="The ID of the process to resume."), 
    device_id: Optional[str] = Field(default=None, description="Optional ID of the device where the process is running. Uses USB device if not specified.")
) -> Dict[str, Any]:
    """Resume a process by ID.
    
    Returns:
        Status information
    """
    try:
        if device_id:
            device = frida.get_device(device_id)
        else:
            device = frida.get_usb_device()
            
        device.resume(pid)
        
        return {"success": True, "pid": pid}
    except Exception as e:
        raise ValueError(f"Failed to resume process {pid}: {str(e)}")


@mcp.tool()
def kill_process(
    pid: int = Field(description="The ID of the process to kill."), 
    device_id: Optional[str] = Field(default=None, description="Optional ID of the device where the process is running. Uses USB device if not specified.")
) -> Dict[str, Any]:
    """Kill a process by ID.
    
    Returns:
        Status information
    """
    try:
        if device_id:
            device = frida.get_device(device_id)
        else:
            device = frida.get_usb_device()
            
        device.kill(pid)
        
        return {"success": True, "pid": pid}
    except Exception as e:
        raise ValueError(f"Failed to kill process {pid}: {str(e)}")


@mcp.resource("frida://version")
def get_version() -> str:
    """Get the Frida version."""
    return frida.__version__


@mcp.resource("frida://processes")
def get_processes_resource() -> str:
    """Get a list of all processes from the USB device as a readable string."""
    device = frida.get_usb_device()
    processes = device.enumerate_processes()
    return "\n".join([f"PID: {p.pid}, Name: {p.name}" for p in processes])


@mcp.resource("frida://devices")
def get_devices_resource() -> str:
    """Get a list of all devices as a readable string."""
    devices = frida.enumerate_devices()
    return "\n".join([f"ID: {d.id}, Name: {d.name}, Type: {d.type}" for d in devices])


