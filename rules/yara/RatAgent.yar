rule OA_RatAgent_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-06"
        description = "Sources or binary of the rat agent (cntunglam/rat, former name aipentest)"
        reference = "https://www.offensive.agency/agent/rat"
    strings:
        $a1 = "X-Aipentest-CRLF" ascii
        $a2 = "aipentest.example" ascii
        $a3 = "__AIPENTEST_DOMXSS__" ascii
        $a4 = "github.com/cntunglam/rat" ascii
        $a5 = "AIPENTEST_HISTORY" ascii
        $a6 = "aipentest-workspace" ascii
    condition:
        2 of them
}
