rule OA_ARACNE_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of ARACNE"
        reference = "https://www.offensive.agency/agent/aracne"
    strings:
        $a1 = "__ARACNE_EXIT__" ascii
        $a2 = "__ARACNE_REPLAN__" ascii
    condition:
        any of them
}
