rule OA_PwnTerm_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-30"
        description = "Code, Go binary or package of the PwnTerm agent (account expiol), fixed User-Agents, self-signed daemon certificate, proof capsules, module paths"
        reference = "https://www.offensive.agency/agent/pwnterm"
    strings:
        $m1 = "PwnTerm-Go-Daemon" ascii
        $m2 = "PwnTerm Local CA" ascii
        $m3 = "PwnTerm-ProofReplay/1" ascii
        $m4 = "PwnTerm-Oracle/1" ascii
        $m5 = "PwnTerm-RawHTTP/1.1" ascii
        $m6 = "PwnTerm-H2Race/2.0" ascii
        $m7 = "PwnTerm-Recon/1" ascii
        $m8 = "pwnterm.proof-capsule/1" ascii
        $m9 = "X-PwnTerm-CSRF" ascii
        $m10 = "PwnTerm-Go/2" ascii
        $m11 = "pwnterm-npm/${version}" ascii
        $m12 = "pwnterm-tsecbench/1.0" ascii
        $p1 = "github.com/expiol/pwnterm" ascii
        $p2 = "PWNTERM_HOME" ascii
        $p3 = "pwnterm-tradecraft" ascii
        $p4 = "pwnterm-web-ui.tar.gz" ascii
        $p5 = "PWNTERM_DAEMON_TOKEN" ascii
    condition:
        filesize < 120MB and (any of ($m*) or 2 of ($p*))
}
