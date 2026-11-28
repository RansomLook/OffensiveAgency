rule IAPENTEST_FORANG_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources or binary of FORANG"
        reference = "https://www.offensive.agency/agents"
    strings:
        $a1 = "FORANG-DirScan" ascii
        $a2 = "forang-selfupdate" ascii
        $a3 = "FORANG Strike" ascii
    condition:
        any of them
}
