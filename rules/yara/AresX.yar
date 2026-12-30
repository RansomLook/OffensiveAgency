rule OA_AresX_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-26"
        description = "Code, binary or console of the ARES X platform (samurai-io account), unrelated to Dreadnode's Ares"
        reference = "https://www.offensive.agency/agent/ares-x"
    strings:
        $m1 = "ARES-Verifier/1.0" ascii
        $m2 = "/.well-known/ares-verify.txt" ascii
        $m3 = "_ares-verify." ascii
        $m4 = "I_UNDERSTAND_ARES_LAB_MODE_IS_UNRESTRICTED" ascii
        $m5 = "I_UNDERSTAND_DISABLE_BEGINNER_MODE" ascii
        $m6 = "ARES X Capture CA" ascii
        $m7 = "ARES X \xE2\x80\x94 Security Assessment Console" ascii
        $p1 = "github.com/samurai-io/ares" ascii
        $p2 = "ARES-X/1.0" ascii
        $p3 = "ares-worker:local" ascii
        $p4 = "ares-egress-proxy" ascii
        $p5 = "ARES_GATE_MODE" ascii
        $p6 = "ares.task=" ascii
    condition:
        filesize < 60MB and (any of ($m*) or 2 of ($p*))
}
