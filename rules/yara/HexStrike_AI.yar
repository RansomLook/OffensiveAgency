rule IAPENTEST_HexStrike_AI_server
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "HexStrike AI MCP server or client (Python scripts)"
        reference = "https://www.offensive.agency/agent/hexstrike"
    strings:
        $s1 = "HexStrike AI Tools API Server is operational" ascii
        $s2 = "HexStrike-HTTP-Framework/1.0" ascii
        $s3 = "HexStrike-BrowserAgent/1.0" ascii
        $s4 = "hexstrikeXSSTest123" ascii
        $s5 = "hexstrike-ai-mcp" ascii
    condition:
        any of ($s1, $s2, $s3, $s4, $s5)
}

rule IAPENTEST_HexStrike_AI_polyglot_webshell
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "GIF/PHP polyglot image of the kind HexStrike AI suggests for file upload tests"
        reference = "https://www.offensive.agency/agent/hexstrike"
    strings:
        $p = "<?php system(" ascii
    condition:
        uint32(0) == 0x38464947 and $p in (0..64)
}
