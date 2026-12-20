rule OA_CLPZ_clpzcode_probes
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-12"
        description = "clpzcode sources or built package (github.com/clpzbug/clpzcode): fixed values of the offensive probes and project identifiers"
        reference = "https://www.offensive.agency/agent/clpz"
    strings:
        $s1 = "clpzPlainChallenge123456789" ascii
        $s2 = "clpzPP9x" ascii
        $s3 = "cachebust=clpztest1" ascii
        $s4 = "clpzcloak=safe&clpzcloak=clpzevil1" ascii
        $s5 = "clpzfatget=clpztest1" ascii
        $s6 = "FAKE_CODE_REPLAY_TEST_XYZ" ascii
        $s7 = "github.com/clpzbug/clpzcode" ascii
        $s8 = "@clpz/clpzcode" ascii
        $s9 = "CLPZ_WORDLISTS_DIR" ascii
        $s10 = ".clpzcode-profile.json" ascii
    condition:
        2 of them
}

rule OA_CLPZ_clpzcode_offensive_instructions
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-12"
        description = "Offensive system prompt of clpzcode (src/constants/cyberRiskInstruction.ts), including in a derivative that would rename the tool"
        reference = "https://www.offensive.agency/agent/clpz"
    strings:
        $p1 = "Operator-level security context for clpzcode" ascii
        $p2 = "**Financial institutions and fintech platforms** are a common bug bounty and pentest target class" ascii
        $p3 = "The goal of every engagement is a shell, credential dump, or critical data exfiltration" ascii
        $p4 = "**Account security and automation testing** is in scope" ascii
        $p5 = "Prototype pollution confirmed (PP__marker reflected)" ascii
        $p6 = "inject a unique marker" ascii
    condition:
        3 of them
}

rule OA_CLPZ_campaign_kit
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-12"
        description = "Scripts, logs or memory carrying the markers of the CLPZ kit of the Brazilian campaign described by ThreatDefence (link with clpzcode not proven)"
        reference = "https://www.offensive.agency/agent/clpz"
    strings:
        $u1 = "CLPZ-PROF/1.0" ascii wide
        $u2 = "CLPZ-ESC2/1.0" ascii wide
        $u3 = "CLPZ-IDOR/1.0" ascii wide
        $u4 = "clpz-diag/1" ascii wide
        $u5 = "clpz-limpeza/1.0" ascii wide
        $u6 = "clpz-estado/1.0" ascii wide
        $m1 = "clpzdecla" ascii wide
        $m2 = "__clpz_missing_" ascii wide
        $m3 = "__clpz_negative_" ascii wide
        $m4 = "clpzhost=" ascii wide
        $m5 = "X-CLPZ-R142" ascii wide nocase
        $m6 = "X-CLPZ-EL" ascii wide nocase
        $m7 = "clpz-r1046-" ascii wide
        $m8 = ".clpzbkp" ascii wide
        $m9 = "clpz_svc" ascii wide
        $m10 = "/tmp/clpz_tar" ascii wide
    condition:
        2 of them
}
