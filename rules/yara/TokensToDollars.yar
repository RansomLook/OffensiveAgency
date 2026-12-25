rule OA_TokensToDollars_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-25"
        description = "Code or npm package of tokens-to-dollars (nikolas-sapa): bug bounty skills, wrap, change-detect, relentless loop"
        reference = "https://www.offensive.agency/agent/tokens-to-dollars"
    strings:
        $m1 = "tokens-to-dollars-research/" ascii
        $m2 = "tokens-to-dollars-change-detect/" ascii
        $m3 = "tokens-to-dollars-bounty-radar/" ascii
        $m4 = "tokens-to-dollars-ingest/" ascii
        $m5 = "tokens-to-dollars-patch-hunter/" ascii
        $m6 = "t2d-analytics" ascii
        $m7 = "Relentless contract" ascii
        $p1 = "tokens-to-dollars" ascii
        $p2 = "roe-manifest" ascii
        $p3 = "T2D_ROOT" ascii
        $p4 = "allow-unmanifested" ascii
        $p5 = "memory/targets/" ascii
        $p6 = "x-t2d-controlled" ascii
        $p7 = "tokens\xE2\x86\x92dollars" ascii
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
