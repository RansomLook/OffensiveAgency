rule IAPENTEST_DeepAudit_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-27"
        description = "Sources or images of DeepAudit"
        reference = "https://www.offensive.agency/agent/deepaudit"
    strings:
        $a1 = "lintsinghua/DeepAudit" ascii
        $a2 = "deepaudit/sandbox" ascii
        $a3 = "logo_deepaudit.png" ascii
    condition:
        2 of them
}
