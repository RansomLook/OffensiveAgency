rule OA_Lyrie_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-25"
        description = "Code of Lyrie (OTT Cybersecurity LLC, repository overthetopseo/lyrie-agent): ai-pentest scanner, lyrie-omega CLI, agent and gateway, a copy or a package that embeds it"
        reference = "https://www.offensive.agency/agent/lyrie"
    strings:
        $m1 = "Lyrie-Security-Scanner/1.0" ascii
        $m2 = "lyrie-baseline-check-404-" ascii
        $m3 = "nonexistent-page-lyrie-test-404" ascii
        $m4 = "lyrie-security-test" ascii
        $m5 = "LyrieAgent/0.1; +https://lyrie.ai" ascii
        $m6 = "lyrie-oast-default-secret-change-me" ascii
        $m7 = "Agentic Attack Compression Radar" ascii
        $m8 = "Lyrie-ThreatFeed/" ascii
        $p1 = "OTT Cybersecurity LLC" ascii
        $p2 = "lyrie-shield: ignore-file" ascii
        $p3 = "research.lyrie.ai" ascii
        $p4 = "Lyrie OMEGA" ascii
        $p5 = "LYRIE_TELEGRAM_TOKEN" ascii
        $p6 = "lyrie-omega" ascii
        $p7 = "https://lyrie.ai" ascii
        $p8 = "OTT-Cybersecurity-LLC/lyrie-ai" ascii
        $p9 = "AI Pentest Skill" ascii
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
