#!/usr/bin/env python3
"""
Frida MCP - Command line entry point for Claude Desktop integration.

This script sets up the Frida MCP server with STDIO transport.
All tools are defined in the frida_mcp/tools/ subpackage.

Claude Desktop config (claude_desktop_config.json):
  {
    "mcpServers": {
      "frida": { "command": "frida-mcp" }
    }
  }
"""

# Import server instance (creates the FastMCP object and shared state)
from frida_mcp.server import mcp  # noqa: F401

# Import all tool modules - this registers all @mcp.tool() decorators
import frida_mcp.tools  # noqa: F401


def main():
    """Run the MCP server (STDIO transport for Claude Desktop)."""
    mcp.run()


if __name__ == "__main__":
    main()
