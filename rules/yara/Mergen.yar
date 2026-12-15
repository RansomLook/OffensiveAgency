rule OA_Mergen_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-12"
        description = "Mergen sources, package or binary: server messages, variables and specific strings"
        reference = "https://www.offensive.agency/agent/mergen"
    strings:
        $a1 = "API-only mode. Use 'mergen web' for the web interface." ascii
        $a2 = "Run 'bun run build' in packages/app/ first." ascii
        $a3 = "mergen-poc-replay" ascii
        $a4 = "MERGEN_DISABLE_SCOPE_FIREWALL" ascii
        $a5 = "MERGEN_DISABLE_MCP_GUARD" ascii
        $a6 = "x-mergen-directory" ascii
        $a7 = "mergen-sbx-" ascii
        $a8 = "data-mergen-ui" ascii
        $a9 = "mcp-guard-baseline.json" ascii
        $a10 = "Named after Mergen, the divine archer" ascii
    condition:
        2 of them
}

rule OA_Mergen_preuve_exportee
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-12"
        description = "Exploitation proof script written by export_poc (.mergen/findings/<session>/poc/*.sh or *.py): names the flaw, the target and the expected markers"
        reference = "https://www.offensive.agency/agent/mergen"
    strings:
        $h = "Mergen replayable PoC -- " ascii
        $s1 = "EXPECTED_MARKERS" ascii
        $s2 = "REPRODUCED: all expected markers observed" ascii
        $s3 = "mergen-poc-replay" ascii
    condition:
        filesize < 2MB and $h in (0..200) and 2 of ($s*)
}

rule OA_Mergen_journal_pare_feu
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-12"
        description = "Scope firewall log (.mergen/firewall-audit.jsonl): one line per blocked or flagged tool call, with the targeted host"
        reference = "https://www.offensive.agency/agent/mergen"
    strings:
        $l = /\{"time":"20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9:.]{8,12}Z","tool":"[a-z_]{2,40}","action":"(blocked|warned)","violations":\[\{"host":"/ ascii
    condition:
        filesize < 100MB and $l at 0
}
