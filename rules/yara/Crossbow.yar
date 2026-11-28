rule OA_Crossbow_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Crossbow"
        reference = "https://www.offensive.agency/agent/crossbow"
    strings:
        $a1 = "crossbow-agent" ascii
        $a2 = "Crossbow Security" ascii
    condition:
        any of them
}
