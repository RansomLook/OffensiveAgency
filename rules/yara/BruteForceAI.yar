rule OA_BruteForceAI_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of BruteForceAI"
        reference = "https://www.offensive.agency/agent/bruteforceai"
    strings:
        $a1 = "BruteForceAI by Mor David" ascii
        $a2 = "BruteForceCore" ascii
        $a3 = "passwordspray" ascii
        $a4 = "bruteforce.db" ascii
    condition:
        2 of them
}
