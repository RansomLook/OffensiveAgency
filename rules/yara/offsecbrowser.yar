rule OA_offsecbrowser_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-21"
        description = "Code of the offsec-browser MCP server (Gabson0x), a copy or a package that embeds it"
        reference = "https://www.offensive.agency/agent/offsec-browser"
    strings:
        $a = "OFFSEC_BROWSER_ALLOWED_HOSTS" ascii
        $b = "xss_reflection_probe" ascii
        $c = "https://evil.example/x" ascii
        $d = "__taintDump" ascii
        $e = "offsec-browser" ascii
        $f = "keyring-free cookie decryption" ascii
    condition:
        filesize < 2MB and 3 of them
}
