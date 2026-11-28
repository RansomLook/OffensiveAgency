rule IAPENTEST_ARTEXglobal_binary
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-22"
        description = "Binary of the global edition of ARTEX (configuration token, update towards jiwoochris/artex-global)"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $a1 = "github.com/Autumn-27/artex" ascii
        $a2 = "artex-enrich/1.0" ascii
        $g1 = "ARTEX_SETUP_TOKEN" ascii
        $g2 = "jiwoochris/artex-global" ascii
    condition:
        (uint32(0) == 0x464c457f or uint16(0) == 0x5a4d or uint32(0) == 0xfeedfacf) and 1 of ($a*) and 1 of ($g*)
}
