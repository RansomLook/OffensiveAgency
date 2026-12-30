rule OA_Oktos_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-26"
        description = "Oktos teamserver (account 1y0n, XRED.TEAM): obfuscated Go binary, or the signed manifest shipped with it"
        reference = "https://www.offensive.agency/agent/oktos"
    strings:
        $b1 = "OKTOS%s_%d" ascii
        $b2 = "oktosC2%s-%d%s" ascii
        $b3 = "shell-beacon.x64.o" ascii
        $b4 = "json:\"memshell_trigger" ascii
        $b5 = "json:\"sideload_pack" ascii
        $b6 = "json:\"rocketmq_instance_id" ascii
        $b7 = "json:\"not_after_enc" ascii
        $b8 = "json:\"goal_scheduler_auto_advance" ascii
        $b9 = "same BOF command format as exec_command" ascii
        $m1 = "\"not_after_enc\"" ascii
        $m2 = "\"build_id_enc\"" ascii
        $m3 = "\"teamserver" ascii
    condition:
        ((uint32(0) == 0x464c457f or uint16(0) == 0x5a4d or uint32(0) == 0xfeedfacf or uint32be(0) == 0xcafebabe)
            and filesize < 400MB and 4 of ($b*))
        or (filesize < 8KB and all of ($m*))
}
