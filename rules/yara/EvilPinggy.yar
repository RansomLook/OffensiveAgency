rule OA_EvilPinggy_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-29"
        description = "Code of the Evil Pinggy MCP server (Veyronn-AI), copy or package that embeds it, or files it drops on a victim (keeper daemon, SOCKS5 relay)"
        reference = "https://www.offensive.agency/agent/evil-pinggy"
    strings:
        $m1 = "PGXPIVOT 1 " ascii
        $m2 = "pgxkeeper_" ascii
        $m3 = "evil-pinggy-probe/" ascii
        $m4 = "===PGX_SECTION" ascii
        $m5 = "/CN=pinggy-redteam" ascii
        $m6 = "def watch(child=child, sock=sock, signature=signature, stop_watch=stop_watch)" ascii
        $m7 = "/tmp/.pgx_" ascii
        $p1 = "evil_pinggy" ascii
        $p2 = "pinggy-redteam" ascii
        $p3 = "PINGGY_MCP_" ascii
        $p4 = "__PGX_" ascii
        $p5 = "free.pinggy.io" ascii
        $p6 = "EVIL_PINGGY_STATE_DIR" ascii
        $p7 = "PreferredAuthentications=none" ascii
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
