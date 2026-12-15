rule OA_BugBountyPlatform_sources
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-14"
        description = "Bug Bounty Platform sources: hard-coded User-Agent, bb_probe probe, common prompt of the nine agents, scope controller"
        reference = "https://www.offensive.agency/agent/bug-bounty-platform"
    strings:
        $s1 = "BugBountyPlatform/1.0 (authorized research; contact owner)" ascii
        $s2 = "You are one of nine agents in an autonomous bug bounty platform." ascii
        $s3 = "the only path from an agent to a target" ascii
        $w1 = "\"bb_probe=1\"" ascii
        $w2 = "Auto-envelope: approval #" ascii
        $w3 = "SESSION_COOKIE = \"bb_session\"" ascii
        $w4 = "BOUNTY_EVIDENCE" ascii
    condition:
        filesize < 2MB and (any of ($s*) or 2 of ($w*))
}

rule OA_BugBountyPlatform_binaire
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-14"
        description = "Released PyInstaller binary (BugBountyPlatform.exe, or BugBountyPlatform for Linux): module and file names of the tool in the archive table"
        reference = "https://www.offensive.agency/agent/bug-bounty-platform"
    strings:
        $pyi = "_MEIPASS" ascii
        $m1 = "security.netguard" ascii
        $m2 = "security.controller" ascii
        $m3 = "orchestrator" ascii
        $f1 = "web\\assets\\favicon.svg" ascii
        $f2 = "web/assets/favicon.svg" ascii
        $v1 = "BugBountyPlatform.exe" wide
        $v2 = "Bug Bounty Platform" wide
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and $pyi and all of ($m*) and (1 of ($f*) or all of ($v*))
}

rule OA_BugBountyPlatform_donnees
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-14"
        description = "Files of a host running the tool: config.json (escalation and approval limits) or panel pages"
        reference = "https://www.offensive.agency/agent/bug-bounty-platform"
    strings:
        $c1 = "\"escalation_max_children\"" ascii
        $c2 = "\"approval_default_ttl_min\"" ascii
        $c3 = "\"max_requests_per_approval\"" ascii
        $p1 = "Bug Bounty Platform</title>" ascii
        $p2 = "<div class=\"logo\">BB</div>" ascii
    condition:
        filesize < 1MB and (all of ($c*) or all of ($p*))
}

