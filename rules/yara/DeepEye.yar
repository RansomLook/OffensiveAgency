rule OA_DeepEye_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Deep Eye"
        reference = "https://www.offensive.agency/agent/deep-eye"
    strings:
        $a1 = "DEEPEYE_PHP_RCE" ascii
        $a2 = "deep-eye-crlf" ascii
        $a3 = "deepeye_sxss_" ascii
        $a4 = "deep_eye_canary" ascii
        $a5 = "rfi-probe-deepeye" ascii
        $a6 = "deepeye.oob.local" ascii
    condition:
        any of them
}
