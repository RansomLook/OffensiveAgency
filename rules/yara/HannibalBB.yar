rule OA_HannibalBB_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of HannibalBB"
        reference = "https://www.offensive.agency/agent/hannibal-bb"
    strings:
        $a1 = "HannibalBB-recon" ascii
        $a2 = "HannibalBB-arsenal" ascii
        $a3 = "hannibal_memory.json" ascii
        $a4 = "You are HannibalBB" ascii
    condition:
        2 of them
}
