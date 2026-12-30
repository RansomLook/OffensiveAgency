rule OA_Zerqon_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-26"
        description = "ZERQON code or binary (BakitGumana/ZERQON, Go module IloveSinigang666/zerqon), copy or package that embeds it"
        reference = "https://www.offensive.agency/agent/zerqon"
    strings:
        $m1 = "zerqon-intel/1.0" ascii
        $m2 = "zerqon-research/1.0" ascii
        $m3 = "X-ZQ-Probe" ascii
        $m4 = "rmwx9y2q" ascii
        $m5 = "rmwhdr7q2" ascii
        $m6 = "__rmwCanary" ascii
        $m7 = "window.ZERQON_TOKEN" ascii
        $m8 = "rmw-host-check.example.com" ascii
        $m9 = "zerqon-probe-nonexistent-" ascii
        $m10 = "github.com/IloveSinigang666/zerqon" ascii
        $p1 = "ZERQON_SANDBOX" ascii
        $p2 = "zerqon-worker" ascii
        $p3 = "X-Zerqon-Token" ascii
        $p4 = "zerqon_token" ascii
        $p5 = "zerqon-egress-proxy" ascii
    condition:
        filesize < 120MB and (any of ($m*) or 2 of ($p*))
}
