rule IAPENTEST_Pojun_plateforme
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Binary or sources of the Pojun platform (ARTEX derivative)"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $a1 = "github.com/chu0119/pojun" ascii
        $a2 = "pojun-selfupdate" ascii
        $a3 = "pojun-mihomo-installer" ascii
        $a4 = "X-Setup-Token-Path" ascii
        $a5 = "Authorized operations console" ascii
        $a6 = "/api/c2/config" ascii
    condition:
        2 of them
}
