rule OA_Elenxa_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources or binary of Elenxa (ARTEX derivative)"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $a1 = "elenxa-enrich/1.0" ascii
        $a2 = "elenxa_token" ascii
        $a3 = "github.com/Aporixa/elenxa" ascii
        $a4 = "elenxa-browser-mcp" ascii
    condition:
        2 of them
}
