rule IAPENTEST_LazyOwn_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Files of the LazyOwn framework"
        reference = "https://www.offensive.agency/agent/lazyown"
    strings:
        $a1 = "LazyOwn Command and Control Center" ascii
        $a2 = "X-LazyOwn-Token" ascii
        $a3 = "lazyown_mcp" ascii
        $a4 = "LazyOwn RedTeam" ascii
    condition:
        filesize < 5MB and 2 of them
}
