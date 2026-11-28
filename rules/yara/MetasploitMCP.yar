rule OA_MetasploitMCP_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of MetasploitMCP"
        reference = "https://www.offensive.agency/agent/metasploitmcp"
    strings:
        $a1 = "Metasploit Tools Enhanced (Streamlined)" ascii
        $a2 = "PAYLOAD_SAVE_DIR" ascii
    condition:
        any of them
}
