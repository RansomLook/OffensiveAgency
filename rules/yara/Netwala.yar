rule OA_Netwala_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Netwala"
        reference = "https://www.offensive.agency/agent/netwala"
    strings:
        $a1 = "NETWALA_ALLOW_LOOPBACK" ascii
        $a2 = "soft_challenge_resolved" ascii
        $a3 = "spawn_subagent_environment" ascii
        $a4 = "NETWALA_FF_RFP" ascii
    condition:
        2 of them
}
