rule IAPENTEST_BreachWeave_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of BreachWeave"
        reference = "https://www.offensive.agency/agent/breachweave"
    strings:
        $a1 = "BreachWeave" ascii
        $a2 = "<title>tch-agent</title>" ascii
    condition:
        filesize < 2MB and any of them
}
