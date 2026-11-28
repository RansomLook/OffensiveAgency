rule IAPENTEST_RAPTOR_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of the RAPTOR framework"
        reference = "https://www.offensive.agency/agent/raptor"
    strings:
        $a1 = "RAPTOR Security Scanner (Authorized Testing)" ascii
        $a2 = "raptor_agentic" ascii
        $a3 = "Recursive Autonomous Penetration Testing and Observation Robot" ascii
        $a4 = "raptor-env-verify/" ascii
    condition:
        filesize < 5MB and ($a1 or 2 of them)
}
