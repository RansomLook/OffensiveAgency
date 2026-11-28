rule IAPENTEST_AgenticBugHunter_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Scripts of Agentic Bug Hunter"
        reference = "https://www.offensive.agency/agent/agentic-bug-hunter"
    strings:
        $a1 = "agentic-bug-hunter/" ascii
        $a2 = "Bug-Bounty-Research" ascii
        $a3 = "spray_orchestrator" ascii
        $a4 = "waf-response-analyzer/1.0" ascii
        $a5 = "hunt_dashboard" ascii
    condition:
        filesize < 5MB and 2 of them
}
