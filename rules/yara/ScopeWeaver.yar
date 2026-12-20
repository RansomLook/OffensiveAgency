rule OA_ScopeWeaver_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources or binary of ScopeWeaver"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $a1 = "scopeweaver-selfupdate" ascii
        $a2 = "ScopeWeaver" ascii
    condition:
        all of them
}
