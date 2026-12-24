rule OA_ARTEX_binary
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "ARTEX binary (Go backend, embedded interface)"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $s1 = "AI autonomous penetration testing system" ascii
        $s2 = "[ARTEX platform control, not target defense]" ascii
        $s3 = "exp%d-worker-i%d" ascii
        $s4 = "artex_token" ascii
        $s5 = "github.com/Autumn-27/artex" ascii
    condition:
        (uint32(0) == 0x464c457f or uint16(0) == 0x5a4d or uint32(0) == 0xfeedfacf) and 3 of them
}

rule OA_ARTEX_arsenal_kit
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-21"
        description = "Code or deployed copy of the ARTEX Arsenal Kit (redirector, relay, MCP C2 bridge, kit manager)"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $s1 = "artex-redirector/1.0" ascii
        $s2 = "artex-redirector-relay/1.0" ascii
        $s3 = "artex-redirector-agent/1.0" ascii
        $s4 = "artex-redirector-mcp/1.0" ascii
        $s5 = "artex-c2-adapters" ascii
        $s6 = "artex-c2-adapter/1.0" ascii
        $s7 = "X-Redirector-Target" ascii
        $s8 = "ARTEX_C2_CONFIG" ascii
        $s9 = "# >>> artex-arsenal-kit >>>" ascii
        $s10 = ".artex-arsenal-kit.json" ascii
        $s11 = "ARTEXPOT_MARKERS" ascii
    condition:
        filesize < 2MB and 2 of them
}
