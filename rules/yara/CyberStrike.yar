rule IAPENTEST_CyberStrike_artifacts
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "CyberStrike: npm package, HackBrowser extension or derivative"
        reference = "https://www.offensive.agency/agent/cyberstrike"
    strings:
        $s1 = "CyberStrike - HackBrowser" ascii
        $s2 = "__csCapturePatched" ascii
        $s3 = "__cs_capture" ascii
        $s4 = "hb2-profile-" ascii
        $s5 = "CSPROBE" ascii
        $s6 = "CYBERSTRIKE_OOB_DOMAIN" ascii
        $s7 = "CYBERSTRIKE_TIER" ascii
        $s8 = "x-cyberstrike-directory" ascii
    condition:
        2 of them
}
