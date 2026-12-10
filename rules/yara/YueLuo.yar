rule OA_YueLuo_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources or binary of YUELuo"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $a1 = "YCode-recon/0.3" ascii
        $a2 = "X-YC-Junk" ascii
    condition:
        any of them
}

rule OA_YueLuo_outils_internes
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-10"
        description = "YUELuo sources or binary: fixed values of the network tools added to ARTEX 0.3.23"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $a1 = "Yc-NotAReal-Pass-000" ascii
        $a2 = "yc-waf-clean-probe" ascii
        $a3 = "yc-ssrf-baseline.invalid." ascii
        $a4 = "wcprobe-%d.%s" ascii
        $a5 = "0.3.23-yueluo" ascii
        $a6 = "ycbk%d" ascii
    condition:
        2 of them
}
