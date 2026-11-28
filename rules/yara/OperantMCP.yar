rule OA_OperantMCP_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of operant-mcp"
        reference = "https://www.offensive.agency/agent/operant-mcp"
    strings:
        $a1 = "oob_start_listener" ascii
        $a2 = "oob_generate_payload" ascii
    condition:
        any of them
}
