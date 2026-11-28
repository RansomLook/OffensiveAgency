rule IAPENTEST_Z3r0_plateforme
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources or configuration of the Z3r0 workbench"
        reference = "https://www.offensive.agency/agent/z3r0"
    strings:
        $a1 = "Z3r0 Console" ascii
        $a2 = "Z3r0-Proxy-Test/1.0" ascii
        $a3 = "admin@z3r0.local" ascii
        $a4 = "A controlled multi-agent workbench for authorized security assessment" ascii
    condition:
        filesize < 5MB and any of them
}
