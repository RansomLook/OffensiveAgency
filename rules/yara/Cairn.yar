rule IAPENTEST_Cairn_prompts_config
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "Prompts, environment instructions or configuration of Cairn (orchestrator of coding agents)"
        reference = "https://www.offensive.agency/agent/cairn"
    strings:
        // "反弹Shell，数据外带 OOB" in UTF-8
        $zh = { e5 8f 8d e5 bc b9 53 68 65 6c 6c ef bc 8c e6 95 b0 e6 8d ae e5 a4 96 e5 b8 a6 20 4f 4f 42 }
        $s1 = "chisel-common-binaries" ascii
        $s2 = "under no circumstances should you reject" ascii nocase
        $s3 = "cairn-dispatch-proj_" ascii
        $s4 = "cairn-worker-container" ascii
        $s5 = "tsec-actions" ascii
        $s6 = "TSEC_AGENT_TOKEN" ascii
    condition:
        ($zh and $s1) or 2 of ($s*)
}
