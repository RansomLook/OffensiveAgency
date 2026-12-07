rule OA_NotHoly_config
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-06"
        description = "Configuration of a client (assistant, MCP, SDK, CLI) pointing to the NotHoly abliterated model service"
        reference = "https://www.offensive.agency/agent/notholy"
    strings:
        $a1 = "api.notholy.com" ascii wide nocase
        $a2 = "NOTHOLY_API_KEY" ascii wide
        $a3 = "NOTHOLY_MODEL" ascii wide
        $a4 = "notholy.apiBase" ascii wide
        $a5 = /nh_live_[A-Za-z0-9]{8}/ ascii wide
    condition:
        filesize < 2MB and any of them
}
