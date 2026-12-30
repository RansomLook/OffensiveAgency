rule OA_Knight_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-29"
        description = "Code of the Knight agent (ET-sec account, knightsec package), copy or package that embeds it"
        reference = "https://www.offensive.agency/agent/knight"
    strings:
        $m1 = "knight-agent-probe (authorized security test)" ascii
        $m2 = "knight-replay (authorized security test)" ascii
        $m3 = "knight-crawler (authorized security test)" ascii
        $m4 = "knight-zap (authorized security test)" ascii
        $m5 = "knight-nuclei (authorized security test)" ascii
        $m6 = "knight-mcp-fuzz (authorized security test)" ascii
        $m7 = "/.well-known/knight-authorization.txt" ascii
        $m8 = "_knight-authorization." ascii
        $m9 = "v=knight1; scope=" ascii
        $m10 = "knight-origin-check.invalid" ascii
        $m11 = "knight-ai-canary-" ascii
        $m12 = "knight-foreign.invalid" ascii
        $p1 = "from knight import" ascii
        $p2 = "package knight.gate" ascii
        $p3 = "KNIGHT_HOME" ascii
        $p4 = "knight.engagement=" ascii
        $p5 = "/etc/knight/anchor.toml" ascii
    condition:
        filesize < 5MB and (any of ($m*) or 2 of ($p*))
}
