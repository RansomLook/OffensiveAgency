rule OA_Watchtower_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Watchtower"
        reference = "https://www.offensive.agency/agent/watchtower"
    strings:
        $a1 = "Authorized IPs and domains restriction was removed per user request" ascii
        $a2 = "pentest_memory.db" ascii
        $a3 = "IDOR Logic Analysis Plan" ascii
        $a4 = "apiroutes-2202" ascii
    condition:
        $a1 or $a3 or 2 of them
}
