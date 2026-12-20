rule OA_OpenHack_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of OpenHack"
        reference = "https://www.offensive.agency/agent/openhack"
    strings:
        $a1 = "X-OpenHack-Client" ascii
        $a2 = "X-OpenHack-Token" ascii
    condition:
        filesize < 2MB and any of them
}

rule OA_OpenHack_pentest
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-18"
        description = "OpenHack pentest engine (ph4): sources, Docker image or standalone executable that embeds it"
        reference = "https://www.offensive.agency/agent/openhack"
    strings:
        $a1 = "compatible; security-assessment" ascii
        $a2 = "ph4-proof-" ascii
        $a3 = "openhack-pentest-" ascii
        $a4 = "ph4.job=" ascii
        $a5 = "ph4-egress-proxy" ascii
        $a6 = "POC-CONFIRMED" ascii
    condition:
        filesize < 200MB and 2 of them
}
