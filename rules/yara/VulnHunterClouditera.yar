rule OA_VulnHunterClouditera_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-16"
        description = "Sources or built packages of the Clouditera VulnHunter platform: installation identifier, worker labels, cookies, VulnForge flow"
        reference = "https://www.offensive.agency/agent/vulnhunter-clouditera"
    strings:
        $a1 = "vhmc_v2_" ascii
        $a2 = "vulnhunter.managed" ascii
        $a3 = "VulnHunter Service listening" ascii
        $a4 = "va_admin_session" ascii
        $a5 = "vulnhunter-master.key" ascii
        $a6 = "youngflow.service.jsonl" ascii
        $a7 = "flows/vulnforge" ascii
    condition:
        2 of them
}
