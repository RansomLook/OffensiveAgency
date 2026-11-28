rule OA_HackSkills_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of HackSkills"
        reference = "https://www.offensive.agency/agent/hackskills"
    strings:
        $a1 = "hack-skills.zip" ascii
        $a2 = "build-hack-skills-zip.yak" ascii
    condition:
        any of them
}
