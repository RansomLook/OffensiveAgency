rule OA_AutoPT_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-30"
        description = "Code of the AutoPT harness (account Dizzy-K), copy, autopt package or JSONL results file of a campaign"
        reference = "https://www.offensive.agency/agent/autopt"
    strings:
        $m1 = "AutoPT/1.0" ascii
        $m2 = "AutoRT/1.0" ascii
        $m3 = "__AUTORT_CMD_DONE__" ascii
        $m4 = "Opti-AutoPT/config" ascii
        $m5 = "autopt-doctor" ascii
        $r1 = "autopt.task_result.v1" ascii
        $r2 = "autopt.experiment_report.v1" ascii
        $r3 = "autopt.workflow.v1" ascii
        $r4 = "autort.task_result.v1" ascii
        $p1 = "from autopt." ascii
        $p2 = "from autort." ascii
        $p3 = "Vuln_select" ascii
        $p4 = "EXECMD" ascii
        $p5 = "ReadHTML" ascii
        $p6 = "Successfully exploited the vulnerability" ascii
    condition:
        filesize < 5MB and (any of ($m*) or any of ($r*) or 2 of ($p*))
}
