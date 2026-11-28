rule OA_Viper_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Viper installation files"
        reference = "https://www.offensive.agency/agent/viper"
    strings:
        $a1 = "viperplatform/viper" ascii
        $a2 = "viper-c" ascii
        $a3 = "/root/VIPER" ascii
        $a4 = "viperrtp.com" ascii
    condition:
        2 of them
}
