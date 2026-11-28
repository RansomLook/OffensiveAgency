rule IAPENTEST_YueLuo_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources or binary of YUELuo"
        reference = "https://www.offensive.agency/agents"
    strings:
        $a1 = "YCode-recon/0.3" ascii
        $a2 = "X-YC-Junk" ascii
    condition:
        any of them
}
