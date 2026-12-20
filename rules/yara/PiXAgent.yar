rule OA_PiXAgent_sources
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-17"
        description = "Sources or deployed extension of PiX (xsec777/PiX-Agent): 30142 dashboard, own multipart boundary, pi-web patch, guards and tools of the Pi extension"
        reference = "https://www.offensive.agency/agent/pix"
    strings:
        $s1 = "PiX Matrix Server is read-only" ascii
        $s2 = "WebKitFormBoundaryPiX" ascii
        $s3 = "PIX_MATRIX_HOST" ascii
        $s4 = "pix-title-fix v1" ascii
        $s5 = "pix-live-matrix.json" ascii
        $w1 = "evaluateShellPreExecution" ascii
        $w2 = "globalADSafetyGate" ascii
        $w3 = "executeDifferentialProbe" ascii
        $w4 = "record_pivot" ascii
        $w5 = "consult_tactics" ascii
        $w6 = "pivot_exec" ascii
        $w7 = "PIX_TOOLS_ROOT" ascii
        $w8 = "WatchdogCeiling" ascii
    condition:
        filesize < 2MB and (any of ($s*) or 3 of ($w*))
}

rule OA_PiXAgent_matrix_page
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-17"
        description = "PiX dashboard page served on port 30142 (scripts/matrix-server.mjs), without authentication"
        reference = "https://www.offensive.agency/agent/pix"
    strings:
        $t = { 3C 74 69 74 6C 65 3E 50 69 58 20 E2 80 94 20 }
        $l = "(Live SSE Matrix)" ascii
        $a = "fetch('/api/matrix')" ascii
    condition:
        filesize < 1MB and $t and ($l or $a)
}
