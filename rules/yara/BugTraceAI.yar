rule IAPENTEST_BugTraceAI_upload_proof
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "PHP proof file dropped by the upload agent of BugTraceAI (BT7331_SUCCESS)"
        reference = "https://www.offensive.agency/agent/bugtraceai"
    strings:
        $php = "<?php" ascii nocase
        $m = "BT7331_SUCCESS" ascii
    condition:
        filesize < 4KB and $php and $m
}

rule IAPENTEST_BugTraceAI_toolkit
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "Sources, payload lists or Go fuzzers of BugTraceAI installed on a server (intruder pivoting)"
        reference = "https://www.offensive.agency/agent/bugtraceai"
    strings:
        $s1 = "bugtraceomni7x9z" ascii
        $s2 = "HACKED BY BUGTRACEAI" ascii
        $s3 = "BUGTRACEAI_7x7" ascii
        $s4 = "BugTraceAI/1.0 XSS-Fuzzer" ascii
        $s5 = "BUGTRACE_XXE_CONFIRMED" ascii
        $s6 = "pp_bugtrace_12345" ascii
        $s7 = "BTAIRCE7331" ascii
        $s8 = "bugtraceaicli.conf" ascii
    condition:
        2 of them
}
