rule OA_Kaiken_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-26"
        description = "Code, skills or configuration of the Kaiken harness (GotiqLab), copy or installation in a project"
        reference = "https://www.offensive.agency/agent/kaiken"
    strings:
        $m1 = "kaiken-browser/0.2" ascii
        $m2 = "X-Kaiken-Client" ascii
        $m3 = "KaikenOob/1.0" ascii
        $m4 = "kaiken-checker.invalid" ascii
        $m5 = ".kaiken-control-" ascii
        $m6 = "kaiken-sandbox-" ascii
        $m7 = "kaiken_http_request" ascii
        $p1 = "from kaiken" ascii
        $p2 = "KAIKEN_MODEL" ascii
        $p3 = "gq-missing-" ascii
        $p4 = "gq/unknown-" ascii
        $p5 = "kaiken.mcp_server" ascii
        $p6 = "-m kaiken mcp" ascii
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
