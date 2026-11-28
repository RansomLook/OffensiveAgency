rule OA_BloodHoundMCP_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of BloodHound-MCP"
        reference = "https://www.offensive.agency/agent/bloodhound-mcp"
    strings:
        $a1 = "BH-Examples" ascii
        $a2 = "BLOODHOUND_URI" ascii
    condition:
        all of them
}
