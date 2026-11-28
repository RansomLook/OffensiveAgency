rule IAPENTEST_SapperV2_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Files of sapper-v2"
        reference = "https://www.offensive.agency/agent/sapper-v2"
    strings:
        $a1 = "sapper engagement graph" ascii
        $a2 = "sapper-v2" ascii
    condition:
        filesize < 1MB and any of them
}
