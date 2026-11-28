rule OA_AutoRedTeamOrchestrator_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of AutoRedTeam-Orchestrator"
        reference = "https://www.offensive.agency/agent/autoredteam-orchestrator"
    strings:
        $a1 = "AutoRedTeam/3.0 (Security Scanner)" ascii
        $a2 = "autort.capability.grants/v1" ascii
        $a3 = "AutoRedTeam-DependencyScanner/1.0" ascii
        $a4 = "AUTORT_TARGET_SCOPE" ascii
    condition:
        2 of them
}
