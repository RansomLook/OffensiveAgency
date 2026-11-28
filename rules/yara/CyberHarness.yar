rule IAPENTEST_CyberHarness_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Binaries or sources of cyber-harness"
        reference = "https://www.offensive.agency/agent/cyber-harness"
    strings:
        $a1 = "github.com/chainreactors/cyber" ascii
        $a2 = "cyber-scan serve" ascii
        $a3 = ".cyber/cyber.yaml" ascii
    condition:
        2 of them
}
