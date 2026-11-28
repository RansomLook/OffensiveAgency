rule OA_CVEngine_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of CVEngine"
        reference = "https://www.offensive.agency/agent/cvengine"
    strings:
        $a1 = "CVENGINE_ALLOW_PRIVATE_TARGETS" ascii
        $a2 = "CVEngine threat intelligence" ascii
        $a3 = "cvengine-sentinel" ascii
        $a4 = "CVENGINE_FIELD_KEY" ascii
    condition:
        2 of them
}
