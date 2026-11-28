rule IAPENTEST_Cochise_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of Cochise"
        reference = "https://www.offensive.agency/agent/cochise"
    strings:
        $a1 = "cochise" ascii
        $a2 = "execute_command" ascii
    condition:
        filesize < 1MB and all of them
}
