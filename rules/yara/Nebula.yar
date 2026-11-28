rule IAPENTEST_Nebula_runtime
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-10"
        description = "Nebula 3: Python package, layers of a derived Kali image or Tauri application"
        reference = "https://www.offensive.agency/agent/nebula"
    strings:
        $s1 = "Nebula/3 knowledge-source-fetcher" ascii
        $s2 = "Nebula/3 knowledge-source-renderer" ascii
        $s3 = "Nebula-Terminal/1" ascii
        $s4 = "Nebula Project Browser CA" ascii
        $s5 = "Nebula 3 Core API" ascii
        $s6 = "nebula-public-ip-update" ascii
        $s7 = "org.nebula.human-terminal" ascii
        $s8 = "io.nebula.security" ascii
    condition:
        2 of them
}
