rule IAPENTEST_WSARTEX_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Binary or sources of WSARTEX"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $a1 = "wsartex-enrich/1.0" ascii
        $a2 = "cmd/wsartex" ascii
        $a3 = "WSARTEX" ascii
    condition:
        $a1 or 2 of them
}
