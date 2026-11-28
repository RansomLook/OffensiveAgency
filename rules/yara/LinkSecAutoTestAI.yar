rule OA_LinkSecAutoTestAI_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources or package of LinkSec AutoTest AI"
        reference = "https://www.offensive.agency/agent/linksec-autotest-ai"
    strings:
        $a1 = "LinkSec" ascii
        $a2 = "_dangerous_cmd" ascii
        $a3 = "c2_beacon" ascii
        $a4 = "webshell_exec" ascii
        $a5 = "/tmp/linksec_" ascii
        $a6 = "LINKSEC_DB" ascii
    condition:
        $a1 and 1 of ($a2, $a3, $a4, $a5, $a6)
}
