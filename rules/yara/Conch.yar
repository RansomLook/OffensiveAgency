rule OA_Conch_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-29"
        description = "Code or binary of the conch reverse shell handler (giuskywalkerxyz), probe and framing markers, PTY upgrade chain, conchpwn account, /tmp/.conch-* files"
        reference = "https://www.offensive.agency/agent/conch"
    strings:
        $m1 = "__CONCH_PROBE__" ascii
        $m2 = "__CONCH_BEGIN_" ascii
        $m3 = "__CONCH_HELPER_READY__" ascii
        $m4 = "CONCH_SH=/bin/sh" ascii
        $m5 = "conchpwn::0:0:root" ascii
        $m6 = "/tmp/.conch-rootsh" ascii
        $m7 = "=== sudo_list_err ===" ascii
        $m8 = "=== writable_etc_files ===" ascii
        $p1 = "[conch-mcp]" ascii
        $p2 = "AI-native reverse shell handler" ascii
        $p3 = "privesc copilot over MCP" ascii
        $p4 = "CONCH_CONTROL" ascii
        $p5 = "conch-logs" ascii
        $p6 = "get_root" ascii
    condition:
        filesize < 30MB and (2 of ($m*) or (1 of ($m*) and 1 of ($p*)) or 2 of ($p*))
}
