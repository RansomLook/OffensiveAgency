rule OA_AIOPS_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of AI-OPS"
        reference = "https://www.offensive.agency/agent/ai-ops"
    strings:
        $a1 = "X-AI-OPS-ApiKey" ascii
        $a2 = "ai-ops-cli" ascii
        $a3 = "ai-ops-cfg-" ascii
    condition:
        any of them
}
