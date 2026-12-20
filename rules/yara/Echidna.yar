rule OA_Echidna_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of Echidna"
        reference = "https://www.offensive.agency/agent/echidna"
    strings:
        $a1 = "Echidna-Pentest" ascii
        $a2 = "Penetration Test Assist" ascii
        $a3 = "@ECHIDNA$" ascii
    condition:
        filesize < 1MB and any of them
}
