rule OA_HuntMCP_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-26"
        description = "Code of the HuntMCP orchestrator (ankitsingh015/HuntMCP, copy BadRequest0404/HuntMCP) or a copy that embeds it"
        reference = "https://www.offensive.agency/agent/huntmcp"
    strings:
        $m1 = "HuntMCP-target-discovery/1.0" ascii
        $m2 = "huntmcp-timing" ascii
        $m3 = "HuntMCPDiscSpecIntrospection" ascii
        $m4 = "hm-cache.invalid" ascii
        $m5 = "HuntMCP-cve-fetch/1.0" ascii
        $m6 = "HuntMCP-bounty-scope/1.0" ascii
        $m7 = "localhost/huntmcp-sandbox" ascii
        $m8 = "TIER2_MCP_SERVERS" ascii
        $m9 = "huntmcp-sbx-" ascii
        $p1 = "HUNTMCP_ACTIVE_POINTER" ascii
        $p2 = "HUNTMCP_ENGAGEMENT_PATH" ascii
        $p3 = "scope_gate_hook.py" ascii
        $p4 = "huntmcp-sandbox" ascii
        $p5 = "mcp__surface-map-mcp" ascii
        $p6 = "switch-engagement.sh" ascii
        $p7 = "HuntBrain" ascii
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
