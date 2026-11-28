rule OA_Pwner_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of pwner"
        reference = "https://www.offensive.agency/agent/pwner"
    strings:
        $a1 = "pwner doctor" ascii
        $a2 = "Central scope enforcement" ascii
    condition:
        any of them
}
