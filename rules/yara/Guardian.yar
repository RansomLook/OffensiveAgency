rule IAPENTEST_Guardian_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of Guardian"
        reference = "https://www.offensive.agency/agent/guardian"
    strings:
        $a1 = "Guardian AI Pentest" ascii
        $a2 = "guardian-cli" ascii
    condition:
        filesize < 2MB and any of them
}
