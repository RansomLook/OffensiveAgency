rule IAPENTEST_ARTEMIS_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of ARTEMIS"
        reference = "https://www.offensive.agency/agent/artemis"
    strings:
        $a1 = "Stanford Trinity" ascii
        $a2 = "Intelligent Supervision" ascii
    condition:
        filesize < 2MB and any of them
}
