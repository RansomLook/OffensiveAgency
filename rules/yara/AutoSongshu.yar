rule OA_AutoSongshu_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-30"
        description = "Code of the AutoSongshu agent (account Cian233, autosongshu-agent package), copy or package that embeds it"
        reference = "https://www.offensive.agency/agent/autosongshu"
    strings:
        $m1 = "AutoSongshu-Agent/0.1" ascii
        $m2 = "AUTOSONGSHU_REFLECT_12345" ascii
        $m3 = "(compatible; AutoSongshu/1.0)" ascii
        $m4 = "AutoSongshu-DNSOOB/1.0" ascii
        $m5 = "__AUTOSONGSHU_BOOTSTRAP__" ascii
        $p1 = "autosongshu_agent" ascii
        $p2 = "AUTOSONGSHU_SCOPE_ALLOWED_HOSTS" ascii
        $p3 = "AUTOSONGSHU_MODEL_API_KEY" ascii
        $p4 = "autosongshu-web" ascii
        $p5 = "AUTOSONGSHU_ARTIFACT_DIR" ascii
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
