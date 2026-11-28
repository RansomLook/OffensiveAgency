rule IAPENTEST_Apex_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of Apex (Pensar)"
        reference = "https://www.offensive.agency/agent/apex"
    strings:
        $a1 = "pensar-apex" ascii
        $a2 = "offSecAgent" ascii
        $a3 = "ScopeViolationError" ascii
        $a4 = "@pensar/apex" ascii
    condition:
        filesize < 5MB and 2 of them
}
