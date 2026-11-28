rule IAPENTEST_RedCell_plateforme
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources or configuration of the REDCELL platform"
        reference = "https://www.offensive.agency/agent/redcell"
    strings:
        $a1 = "ghcr.io/martian56/redcell-" ascii
        $a2 = "redcell_core" ascii
        $a3 = "admin_password_hint" ascii
        $a4 = "REDCELL API" ascii
        $a5 = ".redcell-dev-secrets" ascii
    condition:
        filesize < 5MB and 2 of them
}
