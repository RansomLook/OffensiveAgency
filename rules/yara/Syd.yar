rule OA_Syd_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Syd"
        reference = "https://www.offensive.agency/agent/syd"
    strings:
        $a1 = "bloodhound_exploitation_commands" ascii
        $a2 = "customer_syd_" ascii
        $a3 = "Syd Security" ascii
    condition:
        any of them
}
