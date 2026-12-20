rule OA_Plumb_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-18"
        description = "Plumb sources or workspace"
        reference = "https://www.offensive.agency/agent/plumb"
    strings:
        $a1 = "Plumb documentation reader/1.0" ascii
        $a2 = "expert-trace/v1" ascii
        $a3 = "review_attack_validator" ascii
        $a4 = "review_falsifier" ascii
        $a5 = "PLUMB_MODEL_API_KEY" ascii
        $a6 = "/opt/plumb-lab" ascii
    condition:
        filesize < 5MB and 2 of them
}
