rule OA_Loop_sources
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-17"
        description = "Sources or image of the loop framework (R3DRUN3/loop): fetchd User-Agent, tool server token, network guard, planner and worker prompts"
        reference = "https://www.offensive.agency/agent/loop"
    strings:
        $a1 = "loopkit-fetchd/" ascii
        $a2 = "X-Loop-Tool-Token" ascii nocase
        $a3 = "LOOP_ALLOW_PRIVATE" ascii
        $a4 = "loop-tools-egress" ascii
        $a5 = "Survey the target and record an initial inventory" ascii
        $a6 = "the lease token from your task message" ascii
        $a7 = "from .toolgate import leased" ascii
        $a8 = "Shared dual-graph memory for a planner/worker exploration loop" ascii
        $a9 = "loop only reaches public, external targets" ascii
        $a10 = "Pass the same lease to every fetch/scan/recon tool call" ascii
        $a11 = "NON_EVIDENCE_TOOLS" ascii
        $a12 = "loop-role: tool" ascii
    condition:
        filesize < 5MB and 2 of them
}

rule OA_Loop_k8s_manifest
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-17"
        description = "Kubernetes resource export (kubectl get -o yaml, GitOps repository) describing a loop deployment on kagent"
        reference = "https://www.offensive.agency/agent/loop"
    strings:
        $k = "api.kagent.dev" ascii
        $m1 = "loop-planner" ascii
        $m2 = "loop-worker" ascii
        $m3 = "foundry-deepseek" ascii
        $m4 = "loop-tool-token" ascii
        $m5 = "loop-api-auth" ascii
        $m6 = "fetchd.kagent.svc.cluster.local" ascii
        $m7 = "reconsd.kagent.svc.cluster.local" ascii
        $m8 = "loop-model-api-key" ascii
    condition:
        filesize < 5MB and $k and 2 of ($m*)
}
