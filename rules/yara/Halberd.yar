rule OA_Halberd_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Halberd"
        reference = "https://www.offensive.agency/agent/halberd"
    strings:
        $a1 = "HalberdTrustedIPSet" ascii
        $a2 = "Halberd Attack Agent" ascii
        $a3 = "halberd_security_report.html" ascii
        $a4 = "read_halberd_logs" ascii
    condition:
        any of them
}
