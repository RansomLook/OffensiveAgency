rule OA_Rhodawk_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-25"
        description = "Code of RhodawkAI Bounty Hunter (Rhodawk-AI), a copy, a PyPI package or a plugin that embeds it"
        reference = "https://www.offensive.agency/agent/rhodawk"
    strings:
        $m1 = "rhodawk-bounty-hunter/" ascii
        $m2 = "rhodawk_rce_canary_" ascii
        $m3 = "rhodawk-openapi-ingest/1.0" ascii
        $m4 = "rhodawk-js-crawl/1.0" ascii
        $m5 = "RHODAWK_SPRAY_UNSAFE" ascii
        $m6 = "rhodawk-scope-proxy" ascii
        $p1 = "from rhodawk" ascii
        $p2 = "rhodawk.tools" ascii
        $p3 = "RHODAWK_SCOPE_MANIFEST" ascii
        $p4 = "RHODAWK_HOME" ascii
        $p5 = "rhodawk_scope_gate_init" ascii
        $p6 = "rhodawk-agent" ascii
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
