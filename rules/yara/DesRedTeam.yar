rule OA_DesRedTeam_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-16"
        description = "Sources or binary of the DesRedTeam platform: web shell User-Agent, desredteam Go module, DesShell bridge, commands through .bat files"
        reference = "https://www.offensive.agency/agent/cyberstrikeai"
    strings:
        $u = "DesRedTeam-WebShell/1.0" ascii
        $m1 = "desredteam/internal/c2" ascii
        $m2 = "desredteam/internal/handler" ascii
        $d1 = "cs_exec_bats" ascii
        $d2 = "/deshell/" ascii
        $d3 = "des_shell" ascii
        $d4 = "opensrc-a-scan" ascii
        $d5 = "CN=DesRedTeam" ascii
        $d6 = "DesRedTeam/1.7.4" ascii
    condition:
        $u or (1 of ($m*) and 1 of ($d*)) or 3 of ($d*)
}

rule OA_DesRedTeam_pentrack
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-16"
        description = "DesRedTeam pentrack companion MCP server (operation tracking and copy into the platform)"
        reference = "https://www.offensive.agency/agent/cyberstrikeai"
    strings:
        $a = "DESREDTEAM_BASE_URL" ascii
        $b = "DESREDTEAM_SYNC" ascii
        $c = "desredteam_sync" ascii
        $d = "pentrack" ascii
    condition:
        2 of them
}
