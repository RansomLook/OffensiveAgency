rule IAPENTEST_AIRecon_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources or configuration of AIRecon"
        reference = "https://www.offensive.agency/agent/airecon"
    strings:
        $a1 = "airecon.proxy" ascii
        $a2 = "AIRecon Proxy" ascii
        $a3 = "AIRecon Search" ascii
        $a4 = "airecon-sandbox" ascii
        $a5 = "waff_bypass.json" ascii
    condition:
        filesize < 5MB and 2 of them
}
