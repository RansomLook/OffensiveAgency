rule IAPENTEST_OpenKritt_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of open-kritt"
        reference = "https://www.offensive.agency/agent/open-kritt"
    strings:
        $a1 = "open-kritt-executor-view" ascii
        $a2 = "open-kritt backend listening" ascii
        $a3 = "EXECUTOR_VIEW_BIND_ADDRESS" ascii
        $a4 = "kritt-headless" ascii
    condition:
        filesize < 5MB and 2 of them
}
