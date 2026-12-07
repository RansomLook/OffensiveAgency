rule OA_Shx_Source
{
    meta:
        description = "shx (Ghxstsec/shx): sources or package of the MCP-driven reverse-shell handler, on an operator machine"
        author = "RansomLook Team"
        date = "2026-12-06"
        reference = "https://www.offensive.agency/agent/shx"
    strings:
        $m1 = "__SHX_PROBE__" ascii
        $m2 = "__SHX_B_" ascii
        $m3 = "__SHX_E_" ascii
        $t1 = "shx — shared shell exchange" ascii
        $t2 = "untrusted-target-output" ascii
        $t3 = "shx_arsenal_run" ascii
        $t4 = "/tmp/.shx-" ascii
    condition:
        filesize < 2MB and (2 of ($m*) or (1 of ($m*) and 1 of ($t*)) or 2 of ($t*))
}
