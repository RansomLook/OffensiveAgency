rule OA_DiamondShovel_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-29"
        description = "Sources of Diamond Shovel (core of Shovel)"
        reference = "https://www.offensive.agency/agents"
    strings:
        $a1 = "Paid plugin is not supported in Community Edition" ascii
        $a2 = "Privilege mode must be run as root" ascii
        $a3 = "diamond-shovel-result.json" ascii
        $a4 = "start_api_slave" ascii
    condition:
        2 of them
}
