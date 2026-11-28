rule IAPENTEST_ARTEXCopies_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Deployment files of the ARTEX copies"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $a1 = "mianhuatang11/artex" ascii
        $a2 = "artex-selfupdate" ascii
    condition:
        any of them
}
