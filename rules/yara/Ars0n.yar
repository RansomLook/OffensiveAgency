rule OA_Ars0n_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-26"
        description = "Code of The Ars0n Framework v2 (account R-s0n): Go server, React client, MCP server, WAF probe, or a copy or image that embeds it"
        reference = "https://www.offensive.agency/agent/ars0n"
    strings:
        $m1 = "ars0n-framework/2.0 (+authorized-testing)" ascii
        $m2 = "X-Ars0n-Framework" ascii
        $m3 = "ars0n-probe/2.0 (+authorized-testing)" ascii
        $m4 = "Ars0n-Framework-Webhook-Check/2.0" ascii
        $m5 = "ars0nprobe" ascii
        $m6 = "X-Ars0n-Probe" ascii
        $m7 = "The Ars0n Framework v2 Beta" ascii
        $m8 = "ars0n-framework-v2-server/" ascii
        $p1 = "ars0n-framework-v2-" ascii
        $p2 = "rs0nR" ascii
        $p3 = "ars0n.scan_id" ascii
        $p4 = "ars0n-mcp-server" ascii
        $p5 = "MCP_AUTH_TOKEN" ascii
        $p6 = "rs0n.observer" ascii
        $p7 = "rs0nE" ascii
    condition:
        filesize < 5MB and (any of ($m*) or 2 of ($p*))
}
