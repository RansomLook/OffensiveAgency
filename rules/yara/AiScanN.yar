rule OA_AiScanN_windows_binary
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-01"
        description = "AiScan-N (SecNN) Windows binary, from its version information"
        reference = "https://www.offensive.agency/agent/aiscan-n"
    strings:
        $v1 = "SecNN" wide
        $v2 = "AiScan-N" wide
        $v3 = "github.com/SecNN/AiScan-N" wide
        $n1 = "NUITKA_ONEFILE_PARENT" ascii
    condition:
        uint16(0) == 0x5A4D and $n1 and 2 of ($v*)
}

rule OA_AiScanN_extracted_module
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-01"
        description = "AiScan-N main module, as the Nuitka launcher unpacks it to a temporary folder"
        reference = "https://www.offensive.agency/agent/aiscan-n"
    strings:
        $a1 = "license.secnn.com" ascii
        $a2 = "AiScan-N Tools API" ascii
        $a3 = "AiScan-N-Kali-Server" ascii
        $a4 = "github.com/SecNN/AiScan-N" ascii
        $a5 = "verify_license" ascii
    condition:
        3 of them
}
