rule OA_PHALANX_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-16"
        description = "Sources of the PHALANX framework: War Room, opt-in for dangerous tools, swarm, implant and LavaWall User-Agent"
        reference = "https://www.offensive.agency/agent/phalanx"
    strings:
        $a1 = "PHALANX War Room" ascii
        $a2 = "PHALANX_ALLOW_DANGEROUS" ascii
        $a3 = "PHALANX_FULL_ARSENAL" ascii
        $a4 = "PHALANX-Defense/" ascii
        $a5 = "/tmp/phalanx_implant" ascii
        $a6 = "/tmp/phalanx_sqlmap" ascii
        $a7 = "T3MP3STSwarm" ascii
        $a8 = "LavaWall" ascii
    condition:
        2 of them
}
