rule OA_ZimZilla_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of ZimZilla"
        reference = "https://www.offensive.agency/agent/zimzilla"
    strings:
        $a1 = "zimzilla-scope-validator" ascii
        $a2 = "ZimSuite backend" ascii
        $a3 = "zimzilla/image-gen" ascii
        $a4 = "out-of-scope.yaml" ascii
    condition:
        2 of them
}
