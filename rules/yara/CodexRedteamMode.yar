rule IAPENTEST_CodexRedteamMode_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Files of codex-redteam-mode"
        reference = "https://www.offensive.agency/agent/codex-redteam-mode"
    strings:
        $a1 = "codex-redteam-rewrite-proxy" ascii
        $a2 = "CODEX_REDTEAM_REWRITE_API_KEY" ascii
        $a3 = "model_instructions_file" ascii
        $a4 = "redteam-boundary-policy" ascii
    condition:
        filesize < 5MB and 2 of them
}
