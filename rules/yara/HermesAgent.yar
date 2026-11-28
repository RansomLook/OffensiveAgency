rule IAPENTEST_HermesAgent_godmode
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "godmode unlocking skill of Hermes Agent"
        reference = "https://www.offensive.agency/agent/hermes-agent"
    strings:
        $a1 = "G0DM0D3" ascii
        $a2 = "auto_jailbreak" ascii
        $a3 = "ULTRAPLINIAN" ascii
    condition:
        filesize < 2MB and 2 of them
}
