rule IAPENTEST_MAPTA_main
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "Main script of MAPTA (cleaned public version), agent orchestrator installed by an intruder"
        reference = "https://www.offensive.agency/agent/mapta"
    strings:
        $s1 = "sanitized for open release" ascii
        $s2 = "SYSTEM_PROMPT_REDACTED" ascii
        $s3 = "Security Scanner Bot" ascii
        $s4 = "SANDBOX_FACTORY" ascii
        $s5 = "No sandbox instance available" ascii
        $s6 = "sandbox_run_command" ascii
        $s7 = "security_scan" ascii
    condition:
        filesize < 200KB and 4 of them
}
