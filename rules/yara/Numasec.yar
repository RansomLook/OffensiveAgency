rule IAPENTEST_Numasec_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of numasec"
        reference = "https://www.offensive.agency/agent/numasec"
    strings:
        $a1 = "numasec-appsec-probe/1.2" ascii
        $a2 = "numasec/" ascii
        $a3 = "Numasec - Authorization Successful" ascii
    condition:
        filesize < 5MB and ($a1 or 2 of them)
}
