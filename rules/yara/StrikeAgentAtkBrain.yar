rule OA_StrikeAgentAtkBrain_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-01"
        description = "Source files of the StrikeAgent AtkBrain-Flash platform"
        reference = "https://www.offensive.agency/agent/strikeagent-atkbrain"
    strings:
        $a1 = "StrikeAgent-AtkBrain-Flash-identity/1" ascii
        $a2 = "StrikeAgent-AtkBrain-Flash/proxy-check" ascii
        $a3 = "StrikeAgent-AtkBrain-Flash-triage/1.0" ascii
        $a4 = "atkbrain-flash-backend.service" ascii
        $a5 = "report_pivot_capability" ascii
        $a6 = "ATKBRAIN_PI_BIN" ascii
    condition:
        2 of them
}
