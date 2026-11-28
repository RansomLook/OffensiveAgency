rule IAPENTEST_ZeroSecurity_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources of 0security"
        reference = "https://www.offensive.agency/agent/zerosecurity"
    strings:
        $a1 = "0security/" ascii
        $a2 = "0sec-labs" ascii
        $a3 = "0verse" ascii
        $a4 = "0security-audit-sink" ascii
    condition:
        filesize < 5MB and 2 of them
}
