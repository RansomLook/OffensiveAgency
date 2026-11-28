rule IAPENTEST_Clearwing_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of Clearwing"
        reference = "https://www.offensive.agency/agent/clearwing"
    strings:
        $a1 = "clearwing-asm/0.5" ascii
        $a2 = "Mozilla/5.0 Clearwing/1.0" ascii
    condition:
        filesize < 2MB and any of them
}
