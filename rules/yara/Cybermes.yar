rule IAPENTEST_Cybermes_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of Cybermes"
        reference = "https://www.offensive.agency/agent/cybermes"
    strings:
        $a1 = "Cybermes/3.2 (API Fuzzer)" ascii
        $a2 = "Cybermes/3.2 (Subdomain Recon)" ascii
    condition:
        filesize < 5MB and any of them
}
