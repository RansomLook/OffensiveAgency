rule OA_AutoAR_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-30"
        description = "Code or binary of the AutoAR platform (account h0tak88r), scanners, MCP server, hunt engine"
        reference = "https://www.offensive.agency/agent/autoar"
    strings:
        $m1 = "AutoAR-MCP-Discovery/1.0" ascii
        $m2 = "autoar-mcp-check" ascii
        $m3 = "AutoAR-waf-bypass/1.0" ascii
        $m4 = "AutoAR-CSPGadget/1.0" ascii
        $m5 = "AutoAR-APITest/1.0" ascii
        $m6 = "AUTOAR-CAPTCHA-PROBE-INVALID-TOKEN" ascii
        $m7 = "autoar-form-boundary" ascii
        $m8 = "/autoar-canary-" ascii
        $p1 = "github.com/h0tak88r/AutoAR" ascii
        $p2 = "AUTOAR_HUNT_SECRET" ascii
        $p3 = "X-Autoar-Signature" ascii
        $p4 = "X-Bug-Bounty-Hunter" ascii
        $p5 = "AUTOAR_SCAN_USER_AGENT" ascii
    condition:
        filesize < 200MB and (any of ($m*) or 2 of ($p*))
}
