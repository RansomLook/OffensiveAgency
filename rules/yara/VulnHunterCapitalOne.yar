rule OA_VulnHunterCapitalOne_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-20"
        description = "Skills, runner or results of VulnHunter by Capital One and of its portable re-take"
        reference = "https://www.offensive.agency/agent/vulnhunter-capitalone"
    strings:
        $a1 = "# VulnHunter Security Audit Skill" ascii
        $a2 = "_VULNHUNT_RESULTS_" ascii
        $a3 = "vulnhunter-agent@users.noreply.github.com" ascii
        $a4 = "[VulnHunter] Clean scan" ascii
        $a5 = "VULNHUNT_HOST_CMD" ascii
        $a6 = "name: vulnhunter-run" ascii
        $a7 = "Detected by VulnHunter scan." ascii
    condition:
        filesize < 2MB and 2 of them
}
