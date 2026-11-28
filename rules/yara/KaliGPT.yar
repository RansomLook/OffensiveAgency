rule IAPENTEST_KaliGPT_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of KaliGPT"
        reference = "https://www.offensive.agency/agent/kaligpt"
    strings:
        $a1 = "HackerX WebRequestFramework/1.0" ascii
        $a2 = "SudoHopeX" ascii
        $a3 = "web_request_framework" ascii
    condition:
        filesize < 5MB and 2 of them
}
