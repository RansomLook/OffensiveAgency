rule IAPENTEST_Mitsu_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of Mitsu"
        reference = "https://www.offensive.agency/agent/mitsu"
    strings:
        $a1 = "Mitsu/0.1 (terminal assistant; public search)" ascii
        $a2 = "Red Team Armory" ascii
        $a3 = "Mitsu updater" ascii
    condition:
        filesize < 5MB and ($a1 or 2 of them)
}
