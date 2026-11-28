rule OA_AIVAPT_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of AI-VAPT"
        reference = "https://www.offensive.agency/agent/ai-vapt"
    strings:
        $a1 = "VulnEdge Professional Security Assessment Report" ascii
    condition:
        any of them
}
