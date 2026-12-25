rule OA_McpVanguard_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-25"
        description = "Code of the mcp-vanguard MCP server (skyvanguard): TypeScript sources, dist build or a package that embeds it"
        reference = "https://www.offensive.agency/agent/mcp-vanguard"
    strings:
        $ua1 = "mcp-vanguard/2.0" ascii
        $ua2 = "mcp-vanguard/1.0 CORS-Check" ascii
        $ua3 = "mcp-vanguard/1.0 SecurityHeadersCheck" ascii
        $m1 = "mcp-vanguard-run-" ascii
        $m2 = "mcp-vanguard-hash-" ascii
        $m3 = "generator\" content=\"mcp-vanguard\"" ascii
        $t1 = "vanguard_set_scope" ascii
        $t2 = "vanguard_sqli_test" ascii
        $t3 = "vanguard_reverse_shell_gen" ascii
        $t4 = "vanguard_scope_manager" ascii
        $t5 = "Set-Cookie:crlf=injected" ascii
        $t6 = "vanguard_${Math.random()" ascii
    condition:
        filesize < 2MB and (any of ($ua*) or any of ($m*) or 2 of ($t*))
}
