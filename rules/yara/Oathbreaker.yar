rule OA_Oathbreaker_config
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-01"
        description = "MCP client configuration for the Oathbreaker service"
        reference = "https://www.offensive.agency/agent/oathbreaker"
    strings:
        $a1 = "oathbreaker.ai/mcp" ascii wide
        $a2 = "OATHBREAKER_API_KEY" ascii wide
        $a3 = "oathbreaker-glm-" ascii wide
        $a4 = "oathbreaker.ai/v1" ascii wide
    condition:
        filesize < 2MB and any of them
}
