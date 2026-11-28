rule IAPENTEST_CTFAgent_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of CTF Agent"
        reference = "https://www.offensive.agency/agent/ctf-agent"
    strings:
        $a1 = "ctf-solve" ascii
        $a2 = "Veria Labs" ascii
    condition:
        filesize < 1MB and all of them
}
