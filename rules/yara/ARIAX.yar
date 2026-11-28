rule IAPENTEST_ARIAX_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of ARIA-X"
        reference = "https://www.offensive.agency/agent/aria-x"
    strings:
        $a1 = "(authorized security research)" ascii
        $a2 = "ARIA-X console" ascii
        $a3 = "aria_x" ascii
        $a4 = "ARIA-X Demo Target" ascii
    condition:
        filesize < 5MB and ($a2 or $a4 or 2 of them)
}
