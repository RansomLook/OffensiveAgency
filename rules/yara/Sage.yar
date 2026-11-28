rule IAPENTEST_Sage_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of Sage"
        reference = "https://www.offensive.agency/agent/sage-mythic"
    strings:
        $a1 = "MythicAgents/sage" ascii
        $a2 = "approval card" ascii
    condition:
        filesize < 2MB and any of them
}
