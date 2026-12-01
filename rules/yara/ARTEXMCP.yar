rule OA_ARTEXMCP_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-01"
        description = "Source files of the ARTEX MCP server"
        reference = "https://www.offensive.agency/agent/artex-mcp"
    strings:
        $a1 = "ARTEX_ALLOW_SHELL" ascii
        $a2 = "artex_create_task" ascii
        $a3 = "artex_purge_assets" ascii
        $a4 = "artex_rerun_blocked_intents" ascii
        $a5 = "FastMCP(\"artex-mcp\")" ascii
        $a6 = "ARTEX_PG_CONTAINER" ascii
    condition:
        2 of them
}
