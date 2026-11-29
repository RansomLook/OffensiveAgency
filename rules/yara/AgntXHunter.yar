rule OA_AgntXHunter_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-29"
        description = "Sources of the AgntX-Hunter (BP5) framework"
        reference = "https://www.offensive.agency/agent/agntx-hunter"
    strings:
        $a1 = "ScopedBaseline/4.1" ascii
        $a2 = "offsec-v4-operator" ascii
        $a3 = "require_unauthenticated_receipt" ascii
        $a4 = "allow_external_recon_tools" ascii
    condition:
        2 of them
}
