rule IAPENTEST_ClaudeRed_competences
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Files of the claude-red library"
        reference = "https://www.offensive.agency/agent/claude-red"
    strings:
        $a1 = "claude-red" ascii
        $a2 = "SnailSploit" ascii
    condition:
        filesize < 2MB and all of them
}
