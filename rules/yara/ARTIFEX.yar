rule OA_ARTIFEX_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-10"
        description = "ARTIFEX sources, binary or image"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $m1 = "github.com/sebastianmkk/artifex" ascii
        $a1 = "artifex-enrich/1.0" ascii
        $a2 = "artifex-sandbox-egress" ascii
        $a3 = "FULL-AUTO-REDTEAM" ascii
        $a4 = "artifex_key_" ascii
        $a5 = "artifex-preview-ticket-v1" ascii
        $a6 = "X-Artifex-Mcp-Local" ascii
        $a7 = "ARTIFEX — Autonomous Penetration Testing Console" ascii
    condition:
        $m1 or 2 of ($a*)
}
