rule IAPENTEST_ARTEXCC_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-27"
        description = "Sources or binaries of ARTEX-CC"
        reference = "https://www.offensive.agency/agent/artex-cc"
    strings:
        $a1 = "SREsAreHumanToo/ARTEX-CC" ascii
        $a2 = "ARTEX-CC pentest dashboard" ascii
        $a3 = "(compatible; enricher/1.0)" ascii
    condition:
        any of them
}
