rule OA_Pencheff_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-25"
        description = "Code of Pencheff (PyPI package pencheff, account BalaSriharsha-Ch), a copy or a package that embeds it"
        reference = "https://www.offensive.agency/agent/pencheff"
    strings:
        $m1 = "compatible; PencheffScanner/" ascii
        $m2 = "compatible; PencheffWebScan/" ascii
        $m3 = "compatible; PencheffPulse/" ascii
        $m4 = "compatible; PencheffSqli/" ascii
        $m5 = "compatible; PencheffLLMRedTeam/" ascii
        $m6 = "pencheff_cmdi_test" ascii
        $m7 = "pencheff7x8k" ascii
        $m8 = "__pencheff_xss" ascii
        $m9 = "PENCHEFF_SQLI_CANARY" ascii
        $m10 = "_pencheff_probe_" ascii
        $m11 = "----PencheffBoundary" ascii
        $m12 = "pencheff_baseline_XyZ123" ascii
        $m13 = "pencheff-test.invalid" ascii
        $m14 = "pencheff-asm/1.0" ascii
        $p1 = "from pencheff." ascii
        $p2 = "PencheffHTTPClient" ascii
        $p3 = "PENCHEFF_API_BASE" ascii
        $p4 = "pencheff.core." ascii
        $p5 = "BalaSriharsha-Ch/pencheff" ascii
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
