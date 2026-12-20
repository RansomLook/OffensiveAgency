rule OA_CyberSecuritySkill_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Claude Code CyberSecurity Skills"
        reference = "https://www.offensive.agency/agent/claude-code-cybersecurity-skill"
    strings:
        $a1 = "SecurityRecon/1.0" ascii
        $a2 = "Claude-Code-CyberSecurity-Skill" ascii
        $a3 = "CyberSkill-Scanner/1.0" ascii
    condition:
        any of them
}
