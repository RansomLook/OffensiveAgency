rule OA_Bolt_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of Bolt"
        reference = "https://www.offensive.agency/agent/bolt"
    strings:
        $a1 = "bolt.cyberstrike.io/install.sh" ascii
    condition:
        any of them
}
