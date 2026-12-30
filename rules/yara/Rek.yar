rule OA_Rek_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-26"
        description = "REK code (workflow-builder/rek), Mission Control console, rek_agent agents, reconnaissance scanners and playbooks, copy or package that embeds it"
        reference = "https://www.offensive.agency/agent/rek"
    strings:
        $ua1 = "rek-research/0.3" ascii
        $ua2 = "rek-agent/0.2" ascii
        $ua3 = "REK-Recon-Platform/1.0" ascii
        $ua4 = "rek-email-scanner" ascii
        $m1 = "rek_proof_" ascii
        $m2 = "\"rek<xss\"" ascii
        $m3 = "rek-validation-baseline" ascii
        $m4 = "\"Command-Value\": \"rek-command\"" ascii
        $t1 = "<title>REK \xc2\xb7 Mission Control</title>" ascii
        $t2 = "<title>REK \xe2\x80\x94 Recon Toolkit</title>" ascii
        $t3 = "REK Reconnaissance API" ascii
        $p1 = "from rek_agent" ascii
        $p2 = "RECON_TOOLKIT_DIR" ascii
        $p3 = "REK_LLM_" ascii
        $p4 = "rek_scope" ascii
        $p5 = "rek-playbook" ascii
        $p6 = "~/.rek" ascii
    condition:
        filesize < 2MB and (any of ($ua*, $m*, $t*) or 2 of ($p*))
}
