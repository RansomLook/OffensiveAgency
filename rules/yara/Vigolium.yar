rule OA_Vigolium_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-26"
        description = "Code, binary or package of the Vigolium scanner (account vigolium) and of its Burp and Caido bridges"
        reference = "https://www.offensive.agency/agent/vigolium"
    strings:
        $m1 = "(compatible; Vigolium/" ascii
        $m2 = "olium/0.1 (+https://vigolium.com)" ascii
        $m3 = "Mozilla/5.0 (vigolium-replay)" ascii
        $m4 = "vigolium-recon/1" ascii
        $m5 = "Vigolium Ingest Proxy CA" ascii
        $m6 = "<title>Vigolium Workbench</title>" ascii
        $m7 = "vigolium-caido-bridge" ascii
        $m8 = "vigolium-kit/js-beautify" ascii
        $p1 = "github.com/vigolium/vigolium/" ascii
        $p2 = "VIGOLIUM_" ascii
        $p3 = "vigolium-configs.yaml" ascii
        $p4 = "X-Vigolium-" ascii
        $p5 = "~/.vigolium/" ascii
    condition:
        filesize < 400MB and (any of ($m*) or 2 of ($p*))
}
