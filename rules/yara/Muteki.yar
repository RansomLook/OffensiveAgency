rule OA_Muteki_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Muteki"
        reference = "https://www.offensive.agency/agent/muteki"
    strings:
        $a1 = "Muteki-SRC/" ascii
        $a2 = "MUTEKI_BLACKBOARD_SCRIPT" ascii
        $a3 = "muteki_start_thread" ascii
        $a4 = "MUTEKI_WORKER_ID" ascii
    condition:
        2 of them
}
