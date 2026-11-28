rule IAPENTEST_Ares_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources or binary of Ares"
        reference = "https://www.offensive.agency/agent/ares"
    strings:
        $a1 = "ares-cli" ascii
        $a2 = "LATERAL_ANALYST" ascii
    condition:
        filesize < 20MB and any of them
}
