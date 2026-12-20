rule OA_InsomniaMCP_bridge
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-01"
        description = "Client bridge and manifests of the Insomnia MCP service"
        reference = "https://www.offensive.agency/agent/insomnia-mcp"
    strings:
        $a1 = "insomnia-mcp-bridge/" ascii
        $a2 = "mcp.insom.ai" ascii
        $a3 = "INSOMNIA_API_KEY" ascii
        $a4 = "[insomnia-mcp] Cloud Bridge" ascii
        $a5 = "@insom-ai/mcp-server" ascii
        $a6 = "insomnia_pivot_download" ascii
    condition:
        2 of them
}
