rule OA_Hephaestus_operateur
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-16"
        description = "Orchestration files of the Hephaestus framework: chain of the six agents SCOUT, STRIKE, ANCHOR, HUNTER, SCOUT-HUNTER, ROASTER and launcher agent_runner.py"
        reference = "https://www.offensive.agency/agent/hephaestus"
    strings:
        $a1 = "SCOUT-HUNTER" ascii
        $a2 = "ROASTER" ascii
        $a3 = "ANCHOR" ascii
        $a4 = "STRIKE" ascii
        $b1 = "agent_runner.py" ascii
        $b2 = "AUTHORIZED penetration testing" ascii nocase
    condition:
        filesize < 2MB and $a1 and $a2 and ($a3 or $a4) and 1 of ($b*)
}
