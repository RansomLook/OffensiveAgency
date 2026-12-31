rule OA_HalberdStrike_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-31"
        description = "Code, configuration, web console or report of HalberdStrike (kuaiyelink), a three-module penetration testing agent inspired by PentestGPT"
        reference = "https://www.offensive.agency/agent/halberdstrike"
    strings:
        $m1 = "halberdstrike.db" ascii
        $m2 = "HalberdStrike v1.0" ascii
        $m3 = "halberdstrike.orchestrator" ascii
        $m4 = "HalberdStrike HUD" ascii
        $m5 = { E7 BD 91 E7 BB 9C E6 94 BB E9 98 B2 E6 8C 87 E6 8C A5 E4 B8 AD E5 BF 83 }
        $p1 = "PTTSerializer" ascii
        $p2 = "_SEV_KEYWORDS" ascii
        $p3 = "get_all_tool_hints" ascii
        $p4 = { 41 64 61 70 74 65 72 E9 A2 84 E8 A7 A3 E6 9E 90 }
        $p5 = "auto_approve_risk_levels" ascii
        $p6 = "network_scope_enforcement" ascii
        $p7 = { E6 B8 97 E9 80 8F E6 B5 8B E8 AF 95 E4 BB BB E5 8A A1 E6 A0 91 }
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
