rule OA_Kestrel_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources or binary of KESTREL (ARTEX derivative)"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $a1 = "kestrel-enrich/1.0" ascii
        $a2 = "kestrel_token" ascii
        $a3 = "KESTREL_BIND_ADDR" ascii
        $a4 = "KESTREL_PG_DSN" ascii
    condition:
        2 of them
}
