rule IAPENTEST_VulnBot_source
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "Source code of VulnBot (DeepPentest) installed by an intruder"
        reference = "https://www.offensive.agency/agent/vulnbot"
    strings:
        $s1 = "DeepPentestPrompt" ascii
        $s2 = "Initializing DeepPentest Sessions" ascii
        $s3 = "network tunneling tools are restricted" ascii
        $s4 = "This test is certified and in a simulation environment" ascii
        $s5 = "Auto-Pentest.log" ascii
        $s6 = "hushlogin" ascii
    condition:
        filesize < 500KB and 2 of them
}
