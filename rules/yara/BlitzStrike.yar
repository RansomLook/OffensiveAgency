rule IAPENTEST_BlitzStrike_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of Blitz Strike"
        reference = "https://www.offensive.agency/agent/blitzstrike"
    strings:
        $a1 = "BlitzStrike/2.4" ascii
        $a2 = "blitzstrike oracle probe" ascii
        $a3 = "blitzstrike precedence probe" ascii
        $a4 = "Mozilla/5.0 (recon-agent)" ascii
    condition:
        filesize < 5MB and any of them
}
