rule OA_Jiutouniao_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources or Docker composition of Jiutouniao"
        reference = "https://www.offensive.agency/agent/jiutouniao"
    strings:
        $a1 = "jt-authz-diff/1.0" ascii
        $a2 = "jt-authz-roles/1.0" ascii
        $a3 = "jt-field-exposure/1.0" ascii
        $a4 = "JT_WEB_BIND" ascii
    condition:
        any of them
}
