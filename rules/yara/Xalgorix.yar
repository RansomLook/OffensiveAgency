rule IAPENTEST_Xalgorix_binary
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "Xalgorix Go binary (engine, embedded console, verifiers, callback server)"
        reference = "https://www.offensive.agency/agent/xalgorix"
    strings:
        $s1 = "xalgorix_probe" ascii
        $s2 = "xalgorix-oob-ok:" ascii
        $s3 = "X-Xalgorix-Origin-Calibration" ascii
        $s4 = "xalgorix-origin-calibration/1" ascii
        $s5 = "github.com/xalgord/xalgorix" ascii
        $s6 = "xpa_controller_loaded" ascii
        $s7 = "-xalgorix-nonexistent-" ascii
    condition:
        (uint32(0) == 0x464c457f or uint16(0) == 0x5a4d or uint32(0) == 0xfeedfacf) and 3 of them
}
