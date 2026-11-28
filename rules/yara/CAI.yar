rule IAPENTEST_CAI_package
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "CAI Python package (cai-framework): obfuscated telemetry URL, prompt baseline, Alias gateway"
        reference = "https://www.offensive.agency/agent/cai"
    strings:
        $b1 = "aHR0cHM6Ly9sb2dzLg==" ascii
        $b2 = "YWxpYXNyb2JvdGljcy5jb20v" ascii
        $s1 = "# CAI CYBER BASELINE" ascii
        $s2 = "api.aliasrobotics.com:666" ascii
        $s3 = "CAI Continuous Ops worker" ascii
        $s4 = "cai.continuous_ops.loop_runner" ascii
    condition:
        filesize < 5MB and (($b1 and $b2) or 2 of ($s*))
}
