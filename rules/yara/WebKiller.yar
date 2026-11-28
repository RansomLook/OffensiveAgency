rule OA_WebKiller_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources or application of WebKiller 3.0"
        reference = "https://www.offensive.agency/agent/webkiller"
    strings:
        $a1 = "WebKiller-Installer/3.0" ascii
        $a2 = "com.webkiller.app" ascii
        $a3 = "WebKiller must NEVER announce itself" ascii
        $a4 = "webkiller-genlock" ascii
    condition:
        any of them
}
