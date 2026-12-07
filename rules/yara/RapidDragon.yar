rule OA_RapidDragon_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-06"
        description = "Sources, Electron application (asar archive) or binary of Rapid Dragon"
        reference = "https://www.offensive.agency/agent/rapid-dragon"
    strings:
        $a1 = "rapiddragon_test_value" ascii
        $a2 = "wk-wildcard-probe-zzq9x7" ascii
        $a3 = "WK_CANARY_PROVEN" ascii
        $a4 = "Rapid Dragon-Installer/3.0" ascii
        $a5 = "com.rapiddragon.app" ascii
        $a6 = "wk-attacker.example" ascii
        $a7 = "RAPIDDRAGON_HOME" ascii
        $a8 = "wk-redirect-oob.example" ascii
    condition:
        2 of them
}
