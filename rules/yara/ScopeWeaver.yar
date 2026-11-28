rule IAPENTEST_ScopeWeaver_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources or binary of ScopeWeaver"
        reference = "https://www.offensive.agency/agents"
    strings:
        $a1 = "scopeweaver-selfupdate" ascii
        $a2 = "ScopeWeaver" ascii
    condition:
        all of them
}
