rule OA_AgentHound_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-28"
        description = "AgentHound sources or binary"
        reference = "https://www.offensive.agency/agent/agenthound"
    strings:
        $a1 = "agenthound-artifact-scope-v1" ascii
        $a2 = "X-AgentHound-Secret" ascii
        $a3 = "AGENTHOUND_PG_URI" ascii
        $a4 = "agenthound-server" ascii
    condition:
        any of them
}
