rule OA_RedStrikeAI_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-30"
        description = "Source files of the RedStrike AI framework"
        reference = "https://www.offensive.agency/agent/redstrike-ai"
    strings:
        $a1 = "redstrike-rs_http/1" ascii
        $a2 = "redstrike-program-intel/1" ascii
        $a3 = "redstrike-notifier/1" ascii
        $a4 = "REDSTRIKE_CONSOLE_TOKEN" ascii
        $a5 = "--i-confirm-authorization" ascii
        $a6 = "bad host/origin" ascii
    condition:
        2 of them
}
