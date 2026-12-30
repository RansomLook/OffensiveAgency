rule OA_Odyssey_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-26"
        description = "Code of the Odyssey harness (DalmatianuSebikk account), copy or package that embeds it"
        reference = "https://www.offensive.agency/agent/odyssey"
    strings:
        $m1 = "Odyssey-Assessment/0.1 (+authorized-security-assessment)" ascii
        $m2 = "odyssey-field-web-v1" ascii
        $m3 = "X-Odyssey-Egress-Denied" ascii
        $m4 = "odyssey/security-worker" ascii
        $m5 = "org.odyssey.workstation.connections" ascii
        $m6 = "ODYSSEY \xE2\x80\x94 Cybersecurity Intelligence Harness" ascii
        $m7 = "You are ODYSSEY HAL" ascii
        $m8 = "odyssey_mcp_call" ascii
        $p1 = "OdysseyHarness" ascii
        $p2 = "ChandraSupervisor" ascii
        $p3 = "MonolithStore" ascii
        $p4 = "odyssey-egress-proxy-" ascii
        $p5 = "DalmatianuSebikk/Odyssey" ascii
        $p6 = "FIELD_WEB_USER_AGENT" ascii
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
