rule OA_Villager_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-29"
        description = "Sources of Villager and of its kali-driver"
        reference = "https://www.offensive.agency/agent/villager"
    strings:
        $a1 = "/get/task/status" ascii
        $a2 = "async_tool_villager" ascii
        $a3 = "check_branching_requirement" ascii
        $a4 = "al-1s/kali-image" ascii
        $a5 = "mcp_client_base_url" ascii
    condition:
        2 of them
}
