rule IAPENTEST_OpenHack_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of OpenHack"
        reference = "https://www.offensive.agency/agent/openhack"
    strings:
        $a1 = "X-OpenHack-Client" ascii
        $a2 = "X-OpenHack-Token" ascii
    condition:
        filesize < 2MB and any of them
}
