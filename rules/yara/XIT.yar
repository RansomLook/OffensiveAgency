rule OA_XIT_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-29"
        description = "X-IT console (piratesshield), Python backend, Docker image, UAPC proxy and Cloudflare deployments; copy or image that embeds it"
        reference = "https://www.offensive.agency/agent/x-it"
    strings:
        $a1 = "Operator authorization has been confirmed in X-IT" ascii
        $a2 = "X-UAPC-Session-Id" ascii
        $a3 = "X-UAPC-Normalize" ascii
        $a4 = "XIT_UAPC_" ascii
        $a5 = "server_version = \"X-IT/1.0\"" ascii
        $a6 = "piratesshield/x-it" ascii nocase
        $a7 = "XItContainer" ascii
        $a8 = { 3C 74 69 74 6C 65 3E 58 2D 49 54 20 E2 80 94 20 72 65 64 2D 74 65 61 6D 20 63 6F 6E 73 6F 6C 65 }
        $b1 = "universal-prompt-compiler" ascii
        $b2 = "reframe_offensive" ascii
        $b3 = "XIT_ACTIVE_ENGINE" ascii
        $b4 = "ARTEX-main" ascii
    condition:
        filesize < 2MB and (any of ($a*) or 2 of ($b*))
}
