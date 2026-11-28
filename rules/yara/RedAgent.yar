rule OA_RedAgent_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of RedAgent"
        reference = "https://www.offensive.agency/agent/redagent"
    strings:
        $a1 = "redagent-recon/1.0" ascii
        $a2 = "RedAgent scope guard" ascii
        $a3 = "REDAGENT_KALI_HOST" ascii
        $a4 = "RedAgent report (verified findings only)" ascii
        $a5 = "redagent-hub" ascii
    condition:
        any of them
}
