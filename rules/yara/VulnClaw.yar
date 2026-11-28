rule OA_VulnClaw_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of VulnClaw"
        reference = "https://www.offensive.agency/agent/vulnclaw"
    strings:
        $a1 = "VulnClaw-http_probe_batch" ascii
        $a2 = "VulnClaw-replay/1.0" ascii
        $a3 = "You are VulnClaw." ascii
        $a4 = "VULNCLAW_WEB_PUBLIC_URL" ascii
    condition:
        any of them
}
