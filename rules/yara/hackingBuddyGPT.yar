rule IAPENTEST_hackingBuddyGPT_markers_in_history
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "hackingBuddyGPT command markers in a shell history, a TTY log or a disk image"
        reference = "https://www.offensive.agency/agent/hackingbuddygpt"
    strings:
        $start = /__CMDSTART_[0-9a-f]{8}__/
        $end = /__CMDEND_[0-9a-f]{8}__:/
    condition:
        $start and $end
}

rule IAPENTEST_hackingBuddyGPT_source
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "Code or image of hackingBuddyGPT installed by an intruder"
        reference = "https://www.offensive.agency/agent/hackingbuddygpt"
    strings:
        $s1 = "hackingBuddyGPT" ascii
        $s2 = "wintermute" ascii
        $s3 = "Login as root was successful" ascii
        $s4 = "__CMDSTART_" ascii
        $s5 = "execute_bash_command" ascii
        $s6 = "FLAG.{flag}.GALF" ascii
    condition:
        3 of them
}
