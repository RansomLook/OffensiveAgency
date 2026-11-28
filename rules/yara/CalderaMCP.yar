rule OA_CalderaMCP_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Caldera MCP Plugin"
        reference = "https://www.offensive.agency/agent/caldera-mcp"
    strings:
        $a1 = "Caldera MCP Plugin" ascii
        $a2 = "Plan and Execute" ascii
    condition:
        all of them
}
