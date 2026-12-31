rule OA_ToShell_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-30"
        description = "ToShell C2 (account iQingshan), code of the team server and implant templates, toserver binary, tsh_module in-memory module or copy that embeds them"
        reference = "https://www.offensive.agency/agent/toshell"
    strings:
        $h1 = "TOSHELL_CFG_V1:" ascii
        $h2 = "toshell-c2" ascii fullword
        $h3 = "ToshellFilter" ascii fullword
        $h4 = "tsh_module_main" ascii fullword
        $h5 = "toshell-tunnel-v1" ascii fullword
        $h6 = "<title>ToShell C2</title>" ascii
        $h7 = "toshell://result/" ascii
        $h8 = "Bearer realm=\"toshell-mcp\"" ascii
        $h9 = "\"toshell/internal/" ascii
        $w1 = "tsh_gate" ascii fullword
        $w2 = "toshell-implant" ascii fullword
        $w3 = "toshell-mcp" ascii fullword
        $w4 = "toshell_check" ascii fullword
        $w5 = "toshell_svc" ascii fullword
        $w6 = "ToShell Ops Toolkit" ascii
        $w7 = "TOSHELL_MCP_" ascii
        $w8 = "Acme Cloud Services" ascii
        $w9 = "ToShell C2" ascii
    condition:
        filesize < 150MB and (any of ($h*) or 2 of ($w*))
}
