rule OA_Flounder_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Flounder"
        reference = "https://www.offensive.agency/agent/flounder"
    strings:
        $a1 = "flounder-prepare/0.1" ascii
        $a2 = "Blocked by flounder." ascii
        $a3 = "flounder_audit" ascii
        $a4 = "flounder-prepare-workspace-" ascii
    condition:
        2 of them
}
