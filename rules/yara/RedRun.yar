rule OA_RedRun_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of red-run"
        reference = "https://www.offensive.agency/agent/red-run"
    strings:
        $a1 = "red-run-ctf" ascii
        $a2 = "red-run-legacy" ascii
        $a3 = "SLIVER_SSE_PORT" ascii
    condition:
        2 of them
}
