rule IAPENTEST_BurpAIAgent_extension
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Custom AI Agent extension for Burp Suite"
        reference = "https://www.offensive.agency/agents"
    strings:
        $a1 = "com/six2dez/burp/aiagent" ascii
        $a2 = "com.six2dez.burp.aiagent" ascii
    condition:
        any of them
}
