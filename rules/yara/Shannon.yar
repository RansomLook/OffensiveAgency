rule IAPENTEST_Shannon_report_pdf
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "PDF report produced by Shannon (PDF author named after the tool)"
        reference = "https://www.offensive.agency/agent/shannon"
    strings:
        $a1 = "Shannon | AI Pentester by Keygraph" ascii wide
        $t1 = "Security Assessment Report" ascii wide
    condition:
        uint32(0) == 0x46445025 and $a1 and $t1
}

rule IAPENTEST_Shannon_toolkit
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "Shannon installed on a server (CLI, worker, stealth configuration, php2shell probe)"
        reference = "https://www.offensive.agency/agent/shannon"
    strings:
        $s1 = "shannonPhp2shellProbe" ascii
        $s2 = "shannon.workflow-id" ascii
        $s3 = "shannon.worker-protocol" ascii
        $s4 = "Shannon | AI Pentester by Keygraph" ascii
        $s5 = "@keygraph/shannon" ascii
        $s6 = "syncPlaywrightStealthConfig" ascii
        $s7 = "Initial deliverables checkpoint" ascii
    condition:
        2 of them
}
