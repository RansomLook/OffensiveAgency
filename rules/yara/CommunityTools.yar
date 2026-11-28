rule OA_CommunityTools_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Transilience Community Tools"
        reference = "https://www.offensive.agency/agent/communitytools"
    strings:
        $a1 = "communitytools-kev-lookup" ascii
        $a2 = "communitytools-nvd-lookup" ascii
        $a3 = "transilience-mcp/1.0" ascii
    condition:
        any of them
}
