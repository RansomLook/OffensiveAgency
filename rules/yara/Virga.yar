rule IAPENTEST_Virga_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources or binaries of Virga"
        reference = "https://www.offensive.agency/agent/virga"
    strings:
        $a1 = "Virga C2 - Web UI" ascii
        $a2 = "r74tech/virga" ascii
    condition:
        any of them
}
