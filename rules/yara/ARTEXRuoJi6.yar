rule IAPENTEST_ARTEXRuoJi6_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources or binary of the RuoJi6 line of ARTEX"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $a1 = "RuoJi6/ARTEX" ascii
    condition:
        any of them
}
