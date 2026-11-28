rule IAPENTEST_Decepticon_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of Decepticon"
        reference = "https://www.offensive.agency/agent/decepticon"
    strings:
        $a1 = "decepticon-roe/1" ascii
        $a2 = "decepticon-http-sandbox/1" ascii
        $a3 = "(compatible; Decepticon/1.0)" ascii
    condition:
        filesize < 5MB and any of them
}
