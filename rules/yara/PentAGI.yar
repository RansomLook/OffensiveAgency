rule IAPENTEST_PentAGI_backend
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "PentAGI backend (VXControl) - Go binary or seized image"
        reference = "https://www.offensive.agency/agent/pentagi"
    strings:
        $s1 = "pentagi-terminal-" ascii
        $s2 = "OOB Attack Infrastructure" ascii
        $s3 = "MANDATORY FORWARDED PORTS" ascii
        $s4 = "pentagi_updates_check" ascii
        $s5 = "/api/v1/proxy/updates/pentagi/check" ascii
    condition:
        3 of them
}
