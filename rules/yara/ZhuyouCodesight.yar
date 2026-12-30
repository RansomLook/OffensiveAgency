rule OA_ZhuyouCodesight_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-26"
        description = "Code of the 烛幽 CodeSight platform (Pentest Platform, Gxinglan account), copy or package that embeds it"
        reference = "https://www.offensive.agency/agent/zhuyou-codesight"
    strings:
        $m1 = "PentestPlatform AI-Assisted Scanner" ascii
        $m2 = "PentestPlatform AI-Exploit" ascii
        $m3 = "PentestPlatform/verify" ascii
        $m4 = "CodeSight-AI/1.0" ascii
        $m5 = "PentestCRLFMarker" ascii
        $m6 = "pentest-redirect-test" ascii
        $m7 = "pentest-upload-test-" ascii
        $m8 = "XSSPROVEN" ascii
        $p1 = "PentestPlatform/1.0" ascii
        $p2 = "PentestPlatform/2.0" ascii
        $p3 = "invalid_user_xyz" ascii
        $p4 = "Pentest Platform" ascii
        $p5 = { E7 83 9B E5 B9 BD 20 43 6F 64 65 53 69 67 68 74 }
        $p6 = { E8 87 AA E5 8A A8 E5 8C 96 E6 B8 97 E9 80 8F E6 B5 8B E8 AF 95 E4 B8 8E E4 BB A3 E7 A0 81 E5 AE A1 E8 AE A1 E7 B3 BB E7 BB 9F }
        $p7 = { 41 49 20 E7 8C 8E E6 89 8B }
        $p8 = "xssprobe" ascii
        $p9 = "ai_sbx_" ascii
        $p10 = "app.scanners." ascii
        $p11 = "app.exploiters." ascii
    condition:
        filesize < 3MB and (any of ($m*) or 2 of ($p*))
}
