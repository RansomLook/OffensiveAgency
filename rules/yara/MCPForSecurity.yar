rule IAPENTEST_MCPForSecurity_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "MCP servers of mcp-for-security"
        reference = "https://www.offensive.agency/agent/mcp-for-security"
    strings:
        $a1 = "sqlmap-mcp" ascii
        $a2 = "nuclei-mcp" ascii
        $a3 = "masscan-mcp" ascii
        $a4 = "cyproxio" ascii
    condition:
        filesize < 5MB and 2 of them
}
