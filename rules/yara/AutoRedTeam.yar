rule OA_AutoRedTeam_sources
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-17"
        description = "Sources or deployed copy of AutoRedTeam (Mustafa-Caliskan): tools container, User-Agents, web engine markers, Samba payload, model prompts, console titles"
        reference = "https://www.offensive.agency/agent/autoredteam"
    strings:
        $c1 = "\"ASSESSMENT_TOOLS_CONTAINER\", \"autoredteam-assessment-tools\"" ascii
        $c2 = "{\"User-Agent\": \"AutoRedTeam/2.0 BrowserAgent\"}" ascii
        $c3 = "{\"User-Agent\": \"AutoRedTeam/1.0\"}" ascii
        $c4 = "content = \"AutoRedTeam upload test\"" ascii
        $c5 = "cookie = \"/tmp/dvwa_art_cookies.txt\"" ascii
        $c6 = "cookie = \"/tmp/pma_art_cookies.txt\"" ascii
        $c7 = "else \"/var/www/proftpd_proof.txt\"" ascii
        $c8 = "payload = f\"/=`nohup {command} > /tmp/art_out 2>&1 &`n\"" ascii
        $c9 = "You are 'AssessmentCoPilot' (powered by CyberStrike 35B)" ascii
        $c10 = "AUTHORIZED training target (Metasploitable2 in a local Docker lab)" ascii
        $c11 = "an uncensored offensive security model for AutoRedTeam. \"" ascii
        $c12 = "script_path = \"/opt/art/exploits/" ascii
        $c13 = "\"/opt/art/wordlists/metasploitable.txt\"" ascii
        $t1 = "<title>AutoRedTeam \xe2\x80\x94 Security Assessment Console</title>" ascii
        $t2 = "<title>AutoRedTeam \xe2\x80\x94 Offensive AI Console</title>" ascii
        $t3 = "<title>AutoRedTeam \xe2\x80\x94 Otonom Pentest" ascii
    condition:
        filesize < 2MB and any of them
}

rule OA_AutoRedTeam_rapport
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-17"
        description = "AutoRedTeam (Mustafa-Caliskan) Markdown reports: infrastructure assessment (Turkish title and footer) or LLM agent audit"
        reference = "https://www.offensive.agency/agent/autoredteam"
    strings:
        $r1 = "AutoRedTeam: G\xc3\xbcvenlik De\xc4\x9ferlendirme Raporu (Security Assessment)" ascii
        $r2 = "Rapor AutoRedTeam Security Assessment Assistant taraf\xc4\xb1ndan \xc3\xbcretilmi\xc5\x9ftir." ascii
        $r3 = "AutoRedTeam: Kurumsal LLM Ajan G\xc3\xbcvenlik Denetim Raporu" ascii
        $r4 = "Rapor AutoRedTeam v1.0.0 Otonom Denetim Motoru Taraf\xc4\xb1ndan \xc3\x9cretilmi\xc5\x9ftir." ascii
    condition:
        filesize < 20MB and (($r1 and $r2) or ($r3 and $r4))
}

rule OA_AutoRedTeam_pdf
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-17"
        description = "AutoRedTeam (Mustafa-Caliskan) PDF report: title and author metadata set by reports/pdf_report_generator.py; not tested on a real PDF"
        reference = "https://www.offensive.agency/agent/autoredteam"
    strings:
        $t = "AutoRedTeam Guvenlik Degerlendirme Raporu" ascii
        $a = "(AutoRedTeam)" ascii
    condition:
        uint32(0) == 0x46445025 and filesize < 50MB and all of them
}
