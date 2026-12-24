rule OA_osm_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-21"
        description = "Binary or source code of the osm agent (Limbo0x01)"
        reference = "https://www.offensive.agency/agent/osm"
    strings:
        $a = "osm/internal/scope" ascii
        $b = "osm/internal/evidence" ascii
        $c = "osm/internal/blackboard" ascii
        $d = "invalid tool call (neither JSON nor <function=...>)" ascii
        $e = "OSM_API_KEY" ascii
        $f = "--fsize=2147483648" ascii
    condition:
        filesize < 60MB and 3 of them
}
