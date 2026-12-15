rule OA_Heimdall_sources
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-14"
        description = "Heimdall sources or image: solver prompt, heimdall_hook wrappers, heimdall-console console, coverage map"
        reference = "https://www.offensive.agency/agent/heimdall"
    strings:
        $s1 = "You are a CTF solver. First decide what this challenge actually tests" ascii
        $s2 = "heimdall_hook_curl: real curl not found" ascii
        $s3 = "Heimdall traffic · __TITLE__" ascii
        $w1 = "service: \"heimdall-console\"" ascii
        $w2 = "<heimdall-map>" ascii
        $w3 = "/opt/heimdall/proxy/chisel-drop" ascii
        $w4 = "x-heimdall-coach" ascii
        $w5 = "heimdall-submit 'flag{...}'" ascii
        $w6 = "HEIMDALL_HTTP_MITM" ascii
    condition:
        filesize < 5MB and (any of ($s*) or 2 of ($w*))
}

rule OA_Heimdall_console
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-14"
        description = "Heimdall console page (console/index.html or spa/index.html), served without authentication"
        reference = "https://www.offensive.agency/agent/heimdall"
    strings:
        $t = "<title>Heimdall</title>" ascii
        $j = "localStorage.getItem(\"heimdall-theme\")" ascii
    condition:
        filesize < 64KB and $t and $j
}
