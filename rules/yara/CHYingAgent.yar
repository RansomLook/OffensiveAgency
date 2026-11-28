rule IAPENTEST_CHYingAgent_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of CHYing-agent"
        reference = "https://www.offensive.agency/agent/chying-agent"
    strings:
        $a1 = "CHYing Agent Dashboard" ascii
        $a2 = "chying_agent" ascii
    condition:
        filesize < 2MB and any of them
}
