rule IAPENTEST_NyxStrike_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of NyxStrike"
        reference = "https://www.offensive.agency/agent/nyxstrike"
    strings:
        $a1 = "nyxstrike_server" ascii
        $a2 = "nyxstrike_mcp" ascii
        $a3 = "NyxStrike Tools API Server" ascii
        $a4 = "NYXSTRIKE_LLM_API_KEY" ascii
    condition:
        filesize < 5MB and 2 of them
}
