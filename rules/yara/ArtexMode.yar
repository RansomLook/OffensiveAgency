rule OA_ArtexMode_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-25"
        description = "artex-mode skills (carlosbudiman) for Hermes Agent: artex_graph.py engine, PoC gate, recon-toolkit; copy or install under ~/.hermes/skills"
        reference = "https://www.offensive.agency/agent/artex-mode"
    strings:
        $m1 = "artex_graph.py" ascii
        $m2 = "POC-CONTROL-CLEAN" ascii
        $m3 = "evil-cors-test.example.com" ascii
        $m4 = "recon-pipeline/0.1 (+bugbounty)" ascii
        $m5 = "ARTEX_POC_MODE" ascii
        $m6 = "ARTEX_RECON" ascii
        $m7 = "artex-recon" ascii
        $m8 = "ARTEX-mode dual graph" ascii
        $p1 = "from reconlib" ascii
        $p2 = "link_scope_apexes" ascii
        $p3 = "browse_blocked_until" ascii
        $p4 = "recon-bundle" ascii
        $p5 = "coverage-ledger.md" ascii
        $p6 = "poc_gate" ascii
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
