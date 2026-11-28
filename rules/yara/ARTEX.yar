rule IAPENTEST_ARTEX_binary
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
