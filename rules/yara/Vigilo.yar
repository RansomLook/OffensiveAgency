rule IAPENTEST_Vigilo_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of Vigilo (CERT-EU)"
        reference = "https://www.offensive.agency/agent/vigilo"
    strings:
        $a1 = "Vigilo-Preflight/1.0" ascii
        $a2 = "Vigilo Platform API" ascii
        $a3 = "VIGILO_INTERNAL_PORT" ascii
        $a4 = "vigilo-worker" ascii
    condition:
        filesize < 5MB and 2 of them
}
