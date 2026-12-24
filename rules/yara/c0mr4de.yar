rule OA_c0mr4de_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-22"
        description = "Code of the c0mr4de agent (roshansrikanth21), a copy or a package that embeds it"
        reference = "https://www.offensive.agency/agent/c0mr4de"
    strings:
        $m1 = "c0mr4dexss7" ascii
        $m2 = "__c0mr4de_xss_exec7" ascii
        $m3 = "c0mr4de-osint/1.0" ascii
        $m4 = "c0mr4de-writeups/1.0" ascii
        $p1 = "from c0mr4de" ascii
        $p2 = "c0mr4de.tools" ascii
        $p3 = "C0MR4DE_" ascii
        $p4 = "mcp-approve" ascii
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
