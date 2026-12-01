rule OA_HunterX_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-01"
        description = "Source files of the HunterX framework"
        reference = "https://www.offensive.agency/agent/hunterx"
    strings:
        $a1 = "hunterx-crawler/7" ascii
        $a2 = "hunterx-fingerprint/7" ascii
        $a3 = "HunterX-WebCrawler/1.0" ascii
        $a4 = "HUNTERX_AI_PROVIDER" ascii
        $a5 = "hunterx.api.app:create_app" ascii
        $a6 = "Hunt Director" ascii
    condition:
        2 of them
}
