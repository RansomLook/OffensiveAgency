rule OA_AIDA_plateforme
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Files of the AIDA platform (launcher, MCP server, Docker composition, prompt)"
        reference = "https://www.offensive.agency/agent/aida"
    strings:
        $a1 = "AI-Driven Security Assessment" ascii
        $a2 = "aida_mcp_server" ascii
        $a3 = "aida-pentest" ascii
        $a4 = "vasco0x4/aida-" ascii
        $a5 = "aida_sk_" ascii
        $a6 = "assessments using AIDA (AI-Driven Security Assessment)" ascii
        $a7 = "aida-host-agent" ascii
        $a8 = "aida_runner" ascii
        $a9 = "aida-agent-claude" ascii
    condition:
        filesize < 2MB and 2 of them
}
