rule OA_CyberAutoAgentNG_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Cyber-AutoAgent-ng"
        reference = "https://www.offensive.agency/agent/cyber-autoagent-ng"
    strings:
        $a1 = "double16/Cyber-AutoAgent-ng" ascii
        $a2 = "Cyber-AutoAgent-ng" ascii
    condition:
        any of them
}
