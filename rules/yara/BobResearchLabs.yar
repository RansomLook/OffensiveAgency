rule IAPENTEST_BobResearchLabs_binary
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-22"
        description = "Bob Research Labs binary (renamed ARTEX, Claude access by OAuth token)"
        reference = "https://www.offensive.agency/agents"
    strings:
        $a1 = "github.com/Autumn-27/artex" ascii
        $a2 = "artex-enrich/1.0" ascii
        $b1 = "Bob Research Labs" ascii
        $b2 = "claude-code-20250219" ascii
        $b3 = "You are Claude Code, Anthropic's official CLI for Claude." ascii
    condition:
        (uint32(0) == 0x464c457f or uint16(0) == 0x5a4d or uint32(0) == 0xfeedfacf) and 1 of ($a*) and 2 of ($b*)
}
