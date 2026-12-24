rule OA_RedteamAgent_tool
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-22"
        description = "RedteamAgent code (NeoTheCapt): rtcurl and spec_ingest scripts, orchestrator configuration and start-up"
        reference = "https://www.offensive.agency/agent/redteamagent"
    strings:
        $a = "Redteam Orchestrator" ascii
        $b = "redteam-allinone" ascii
        $c = "REDTEAM_ORCHESTRATOR_" ascii
        $d = "redteam-orch-run-" ascii
        $e = "RTCURL_USER_AGENT_FILE" ascii
        $f = "RTCURL_SCOPE_FILE" ascii
        $g = "[Engagement] OUT OF SCOPE" ascii
        $h = "/engagement/scope.json" ascii
    condition:
        filesize < 2MB and 2 of them
}
