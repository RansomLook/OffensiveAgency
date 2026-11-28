rule IAPENTEST_CyberAutoAgent_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of Cyber-AutoAgent"
        reference = "https://www.offensive.agency/agent/cyber-autoagent"
    strings:
        $a1 = "Cyber-AutoAgent" ascii
        $a2 = "cyberautoagent" ascii
    condition:
        filesize < 2MB and all of them
}
