rule OA_ARTEXUltra_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-15"
        description = "Source or binary of the ARTEX Ultra server: threat-intelligence User-Agent, runtime guard, decoys, sandbox"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $u = "ARTEX-Ultra/intel-fetch" ascii
        $a1 = "github.com/Autumn-27/artex/security/policy" ascii
        $a2 = "sec_risk_engine_enabled" ascii
        $a3 = "honeypot_product" ascii
        $a4 = "possible honeypot: " ascii
        $a5 = "ARTEX_TOOL_SANDBOX" ascii
        $a6 = "untrusted_followup" ascii
        $a7 = "/api/v1/security/emergency-stop" ascii
    condition:
        $u or 3 of ($a*)
}

rule OA_ARTEXUltra_release
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-15"
        description = "artex-release loader of ARTEX Ultra (verification and installation of Ed25519-signed policy packages)"
        reference = "https://www.offensive.agency/agent/artex"
    strings:
        $r1 = "path to the release package JSON" ascii
        $r2 = "directory to install verified rules into" ascii
        $r3 = "comma-separated hex public keys the package must be signed by" ascii
        $m = "github.com/Autumn-27/artex/security/release" ascii
    condition:
        2 of ($r*) or ($m and 1 of ($r*))
}
