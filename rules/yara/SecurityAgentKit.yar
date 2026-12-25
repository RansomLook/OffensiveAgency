rule OA_SecurityAgentKit_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-25"
        description = "Code of RiskVoid Security Agent Kit (rvkit): repository copy, kali-mcp and harness images, Colab notebook"
        reference = "https://www.offensive.agency/agent/security-agent-kit"
    strings:
        $m1 = "rv-llm/1.0 (RiskVoid agent kit" ascii
        $m2 = "Passw0rd!sweep" ascii
        $m3 = "rvkit-browser" ascii
        $m4 = "Mozilla/5.0 (rvkit research)" ascii
        $m5 = "qwen38-27b-obl" ascii
        $m6 = "RVKIT_ENDPOINT" ascii
        $m7 = "RiskVoid agent kit" ascii
        $m8 = "\"User-Agent\", \"rvkit\"" ascii
        $m9 = "\"User-Agent\": \"rvkit\"" ascii
        $m10 = "rvkit-intel" ascii
        $p1 = "rvkit" ascii
        $p2 = "RiskVoid" ascii
        $p3 = "rvpolicy" ascii
        $p4 = "RVKIT_" ascii
        $p5 = "rv_routes" ascii
        $p6 = "findings-mcp" ascii
        $p7 = "worker-mcp" ascii
        $p8 = "/opt/kali-mcp" ascii
        $p9 = "rv-sandbox" ascii
        $p10 = "RV_CRED_" ascii
        $p11 = "rvMarker" ascii
        $p12 = "riskvoid-planner" ascii
        $p13 = "RV_LEDGER" ascii
        $p14 = "/work/{eng}" ascii
        $p15 = "[RiskVoid]" ascii
    condition:
        filesize < 3MB and (any of ($m*) or 2 of ($p*))
}
