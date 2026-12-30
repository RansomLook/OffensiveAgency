rule OA_NeuroArtex_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-29"
        description = "Code, binary or deployed copy of NeuroArtex (JoasASantos account), ARTEX derivative with a C2 bridge and 21 worker tools"
        reference = "https://www.offensive.agency/agent/neuroartex"
    strings:
        $m1 = "github.com/BaaRai/NeuroArtex" ascii
        $m2 = "neuroArtexExtraTools" ascii
        $m3 = "neuroartex_c2_execute" ascii
        $m4 = "/api/neuroartex/c2" ascii
        $m5 = "NeuroArtex-Scanner/1.0" ascii
        $m6 = "[NeuroArtex Auto-Vote]" ascii
        $m7 = "neuroartex-mcp-server" ascii
        $m8 = "NeuroArtex \xe2\x80\x94 Autonomous Red Team" ascii
        $p1 = "from c2.c2_adapter import load_adapters" ascii
        $p2 = "from c2.operations.engine import C2OperationsEngine" ascii
        $p3 = "neuroartex_auto_vote" ascii
        $p4 = "neuroartex-logo.svg" ascii
    condition:
        filesize < 200MB and (any of ($m*) or 2 of ($p*))
}
