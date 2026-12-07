rule OA_Noruma_Gateway
{
    meta:
        description = "noruma (bitbytelabio/noruma): sources or binary of the gateway that pools Claude Code and ChatGPT subscriptions, on an operator machine or a server"
        author = "RansomLook Team"
        date = "2026-12-07"
        reference = "https://www.offensive.agency/agent/noruma"
    strings:
        $n1 = "noruma-auth-gateway" ascii
        $n2 = "NORUMA_HOME" ascii
        $n3 = "auth-gateway.token" ascii
        $n4 = "NORUMA_CLAUDE_CODE_VERSION" ascii
        $n5 = "noruma/" ascii
        $c1 = "(external, cli)" ascii
        $c2 = "codex_cli_rs" ascii
        $c3 = "/v1/credentials/check" ascii
        $c4 = "import-omp" ascii
    condition:
        filesize < 60MB and (2 of ($n*) and 1 of ($c*))
}

rule OA_Noruma_SDK
{
    meta:
        description = "noruma: Rust agent SDK ported from Norma (noruma-* crates), sources or binary"
        author = "RansomLook Team"
        date = "2026-12-07"
        reference = "https://www.offensive.agency/agent/noruma"
    strings:
        $a1 = "noruma-agentcore" ascii
        $a2 = "noruma-harness" ascii
        $a3 = "noruma-tool" ascii
        $a4 = "noruma-browser" ascii
        $a5 = "noruma/0.1" ascii
        $a6 = "noruma-noa" ascii
    condition:
        filesize < 60MB and 3 of them
}
