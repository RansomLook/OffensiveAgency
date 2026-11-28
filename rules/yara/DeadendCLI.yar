rule IAPENTEST_DeadendCLI_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of Deadend CLI"
        reference = "https://www.offensive.agency/agent/deadend-cli"
    strings:
        $a1 = "deadend_cli" ascii
        $a2 = "Deadend CLI" ascii
    condition:
        filesize < 1MB and all of them
}
