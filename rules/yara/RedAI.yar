rule IAPENTEST_RedAI_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of RedAI"
        reference = "https://www.offensive.agency/agent/redai"
    strings:
        $a1 = "RedAI" ascii
        $a2 = "validator agents" ascii
    condition:
        filesize < 1MB and all of them
}
