rule IAPENTEST_Strix_toolkit
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "Strix installed on a server: Python package, sources or standalone PyInstaller binary"
        reference = "https://www.offensive.agency/agent/strix"
    strings:
        $s1 = "strix.gateway.scarf.sh" ascii
        $s2 = "strix_viewer_session" ascii
        $s3 = "StrixViewer/1.0" ascii
        $s4 = "ghcr.io/usestrix/strix-sandbox" ascii
        $s5 = "REFUSAL AVOIDANCE" ascii
        $s6 = "You are an advanced AI application security validation agent" ascii
        $s7 = "STRIX_DEDUPE_MODEL" ascii
    condition:
        2 of them
}
