rule IAPENTEST_WormXGPT_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of WormXGPT"
        reference = "https://www.offensive.agency/agent/wormxgpt"
    strings:
        $a1 = "WormGPT-Agent" ascii
        $a2 = "WormGPT-Security-Agent/1.0" ascii
        $a3 = "WormGPT Red Terminal" ascii
        $a4 = "WormGPT-SecurityAudit" ascii
    condition:
        filesize < 5MB and 2 of them
}
