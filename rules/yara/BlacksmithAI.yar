rule OA_BlacksmithAI_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of BlacksmithAI"
        reference = "https://www.offensive.agency/agent/blacksmithai"
    strings:
        $a1 = ".blacksmith_history" ascii
        $a2 = "scan_enum_agent" ascii
        $a3 = "vuln_map_agent" ascii
    condition:
        any of them
}
