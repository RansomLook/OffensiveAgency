rule OA_AnyPoC_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-31"
        description = "Code, /anypoc skill, Docker images or output of the AnyPoC tool (zzjas), vulnerability research and proof of concept generation by Claude Code or Codex"
        reference = "https://www.offensive.agency/agent/anypoc"
    strings:
        $m1 = "You are running an AnyPoC skill" ascii
        $m2 = "User-Triggerable PoC Principle" ascii
        $m3 = "zzjas/anypoc-common" ascii
        $m4 = "zzjas/anypoc-base" ascii
        $m5 = "anypoc.core.manager" ascii
        $m6 = "/opt/anypoc/src" ascii
        $m7 = "AnyPoC skill subcommands" ascii
        $m8 = "anypoc-hunt-" ascii
        $p1 = "from anypoc" ascii
        $p2 = "from caw import" ascii
        $p3 = "CAW_AUTH_DIR" ascii
        $p4 = "report_to_submit.md" ascii
        $p5 = "IMPOSSIBLE.md" ascii
        $p6 = "poc_generation.traj.json" ascii
        $p7 = "POC_OUTPUT_DIR" ascii
        $p8 = "ANYPOC_HOME" ascii
    condition:
        filesize < 2MB and (any of ($m*) or 2 of ($p*))
}
