rule OA_HackerAI_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "Sources of HackerAI"
        reference = "https://www.offensive.agency/agent/hackerai"
    strings:
        $a1 = "abuse@hackerai.co" ascii
        $a2 = "hackerai-max" ascii
        $a3 = "Allow HackerAI to run this terminal command?" ascii
        $a4 = "HackerAI-Desktop" ascii
    condition:
        any of them
}
