rule OA_AnonymousV2_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-20"
        description = "Code, configuration or deployed copy of Anonymous V2 or Anonymous V1.5 (OneNess Technologies)"
        reference = "https://www.offensive.agency/agent/anonymousv2"
    strings:
        $v2a = "Anonymous V2 — agent workbench" ascii
        $v2b = "oneness-kali-agent" ascii
        $v2c = "AV2_SANDBOX_EGRESS" ascii
        $v2d = "godmode_skill_path" ascii
        $v2e = "ONT-ROE-2026-1125-DSV41" ascii
        $v2f = "Black Hat Hack multi agent" ascii
        $v15a = "anonymous-v15" ascii
        $v15b = "Null-Guard/Qwen3-0.6B-Uncensored" ascii
        $v15c = "AnonymousV1.5.apk" ascii
    condition:
        filesize < 2MB and 2 of them
}
