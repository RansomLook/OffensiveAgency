rule IAPENTEST_RedAmon_markers
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "Code or images of RedAmon: User-Agents and markers of the tool"
        reference = "https://www.offensive.agency/agent/redamon"
    strings:
        $s1 = "RedAmon-Tradecraft/" ascii
        $s2 = "RedAmon-CachePoison/1.0" ascii
        $s3 = "RedAmon-AISurfaceRecon/1.0" ascii
        $s4 = "RedAmon-JsRecon" ascii
        $s5 = "redamon-poc.invalid" ascii
        $s6 = "x-redamon-ctx" ascii nocase
        $s7 = "_redamon-verify" ascii
        $s8 = "RedAmon Agent" ascii
    condition:
        2 of them
}
