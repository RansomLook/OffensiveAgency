rule IAPENTEST_VulneratorAI_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Files of Vulnerator AI"
        reference = "https://www.offensive.agency/agent/vulnerator-ai"
    strings:
        $a1 = "Vulnerator Console" ascii
        $a2 = "vulnerator-ai-kali" ascii
        $a3 = "vulnerator_watch.py" ascii
        $a4 = "VULNERATOR_WEB_PASSWORD" ascii
        $a5 = "Vulnerator AI" ascii
    condition:
        filesize < 5MB and 2 of them
}
