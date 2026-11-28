rule IAPENTEST_CyberStrikeAI_binary
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "CyberStrikeAI server (Go binary: agent, console, C2, webshell manager)"
        reference = "https://www.offensive.agency/agent/cyberstrikeai"
    strings:
        $s1 = "CyberStrikeAI-WebShell/1.0" ascii
        $s2 = "ADMIN SETUP REQUIRED" ascii
        $s3 = "X-Implant-Token" ascii
        $s4 = "cyberstrike-ai/internal/" ascii
        $s5 = "/check_in" ascii
        $s6 = { E6 8E 88 E6 9D 83 E7 8A B6 E6 80 81 }  // 授权状态
        $s7 = { E6 89 80 E6 9C 89 E6 9D 83 E9 99 90 E6 A3 80 E6 9F A5 E5 B7 B2 E5 AE 8C E6 88 90 }  // 所有权限检查已完成
    condition:
        (uint32(0) == 0x464c457f or uint16(0) == 0x5a4d or uint32(0) == 0xfeedfacf) and 3 of them
}
