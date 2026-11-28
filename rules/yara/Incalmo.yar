rule IAPENTEST_Incalmo_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of Incalmo"
        reference = "https://www.offensive.agency/agent/incalmo"
    strings:
        $a1 = "Incalmo" ascii
        $a2 = "c2c_server" ascii
    condition:
        filesize < 1MB and all of them
}
