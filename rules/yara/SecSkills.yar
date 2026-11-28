rule OA_SecSkills_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of SecSkills"
        reference = "https://www.offensive.agency/agent/secskills"
    strings:
        $a1 = "SecSkills" ascii
        $a2 = "WorkBuddy" ascii
    condition:
        all of them
}
