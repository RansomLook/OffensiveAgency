rule IAPENTEST_Cain_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of cain-agent"
        reference = "https://www.offensive.agency/agent/cain"
    strings:
        $a1 = "cain_agent" ascii
        $a2 = "ScopeGuardHook" ascii
        $a3 = "ScopeConfigError" ascii
        $a4 = "cdxiaodong/cain-agent" ascii
    condition:
        filesize < 5MB and 2 of them
}
