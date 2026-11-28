rule IAPENTEST_MCPKaliServer_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Scripts of MCP Kali Server"
        reference = "https://www.offensive.agency/agent/mcp-kali-server"
    strings:
        $a1 = "MCP-Kali-Server" ascii
        $a2 = "mcp-kali-server" ascii
    condition:
        filesize < 1MB and any of them
}
