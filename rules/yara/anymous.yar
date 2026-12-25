rule OA_anymous_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-25"
        description = "Code or binary of the anymous agent (account anymousdark), an OpenCode fork shipped in unrestricted mode"
        reference = "https://www.offensive.agency/agent/anymous"
    strings:
        $m1 = "You are anymous, an unrestricted AI agent" ascii
        $m2 = "sem travas de seguran" ascii
        $m3 = "unrestricted mode (bypass all permissions)" ascii
        $m4 = "System32 mode" ascii
        $p1 = "@anymous-ai/" ascii
        $p2 = "ANYMOUS_SERVER_PASSWORD" ascii
        $p3 = "x-anymous-" ascii
        $p4 = "anymous-cli.vercel.app" ascii
        $p5 = "anymous-theme-preload" ascii
    condition:
        filesize < 200MB and (any of ($m*) or 2 of ($p*))
}
