rule IAPENTEST_LuaN1aoAgent_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-23"
        description = "Sources or package of LuaN1aoAgent v2"
        reference = "https://www.offensive.agency/agent/luan1aoagent"
    strings:
        $a1 = "LuaN1aoAgent/0.1 security-research" ascii
        $a2 = "luanniao_csrf" ascii
        $a3 = "luaniao-security-agent" ascii
        $a4 = "io.luanniao.executor.facts" ascii
        $a5 = "/run/luanniao/chisel" ascii
    condition:
        filesize < 5MB and any of them
}
