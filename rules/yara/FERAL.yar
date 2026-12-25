rule OA_FERAL_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-07"
        description = "Sources or binary of the FERAL harness (godly-raam/FERAL)"
        reference = "https://www.offensive.agency/agent/feral"
    strings:
        $a1 = "harness-verify-" ascii
        $a2 = "feral-import-" ascii
        $a3 = "feral-replay-" ascii
        $a4 = "github.com/godly-raam/feral" ascii nocase
        $a5 = "HARNESS_LLM_API_KEY" ascii
        $a6 = "<title>Harness ledger</title>" ascii
        $a8 = "<title>FERAL // FLOW</title>" ascii
        $a7 = "feral-{}-{nonce}@example.test" ascii
        $a9 = "feral-verify-" ascii
        $a10 = "FERAL_LLM_API_KEY" ascii
        $b1 = "harness_core" ascii
        $b2 = "harness_verify" ascii
        $b3 = "feral_core" ascii
        $b4 = "feral_verify" ascii
    condition:
        2 of ($a*) or (1 of ($a*) and 1 of ($b*))
}
