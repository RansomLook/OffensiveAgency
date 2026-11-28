rule IAPENTEST_DarkMoon_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Files of DarkMoon (open edition)"
        reference = "https://www.offensive.agency/agent/darkmoon"
    strings:
        $a1 = "ascit/darkmoon" ascii
        $a2 = "ascit/opencode-darkmoon" ascii
        $a3 = "darkmoon-mcp" ascii
        $a4 = "entrypoint-darkmoon.sh" ascii
        $a5 = "CommandGateway" ascii
    condition:
        filesize < 5MB and 2 of them
}
