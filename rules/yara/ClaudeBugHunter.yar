rule OA_ClaudeBugHunter_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Claude-BugHunter"
        reference = "https://www.offensive.agency/agent/claude-bughunter"
    strings:
        $a1 = "Claude-BugHunter-CVE-Refresh" ascii
        $a2 = "claude-bughunter-cbh" ascii
        $a3 = "claude-bughunter-eval-oracle" ascii
    condition:
        any of them
}
