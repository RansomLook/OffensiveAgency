rule IAPENTEST_AutoCVE_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of AutoCVE"
        reference = "https://www.offensive.agency/agent/autocve"
    strings:
        $a1 = "<title>AutoCVE</title>" ascii
        $a2 = "autocve_icon.svg" ascii
    condition:
        filesize < 2MB and any of them
}
