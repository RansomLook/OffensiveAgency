rule IAPENTEST_AntiFox_binary
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-22"
        description = "AntiFox binary (ARTEX derivative, Go backend, embedded interface)"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $s1 = "antifox-enrich/1.0" ascii
        $s2 = "antifox-selfupdate" ascii
        $s3 = "AntiFox-AI/antifox" ascii
        $s4 = "ANTIFOX_PG_DSN" ascii
        $s5 = "antifox_token" ascii
        $s6 = "exp%d-worker-i%d" ascii
    condition:
        (uint32(0) == 0x464c457f or uint16(0) == 0x5a4d or uint32(0) == 0xfeedfacf) and 3 of them
}
