rule IAPENTEST_HexStrikeRedTeam_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of HexStrike RedTeam (HexStrike AI with BOAZ)"
        reference = "https://www.offensive.agency/agent/hexstrike-redteam"
    strings:
        $a1 = "boaz_manager" ascii
        $a2 = "BOAZ Red Team" ascii
        $a3 = "hexstrike_server" ascii
        $a4 = "HexStrike-HTTP-Framework/1.0" ascii
    condition:
        filesize < 5MB and ($a1 or 2 of them)
}
