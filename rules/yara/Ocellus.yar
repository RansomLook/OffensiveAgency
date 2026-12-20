rule OA_Ocellus_noeud
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-17"
        description = "ocellus-node binary or Ocellus Go sources: port survey (User-Agent Ocellus-Survey), node protocol, SSH probe (sentinels and grep pattern)"
        reference = "https://www.offensive.agency/agent/ocellus"
    strings:
        $a1 = "Ocellus-Survey/1.0" ascii
        $a2 = "Ocellus-Node-Protocol" ascii
        $a3 = "___OCELLUS_FILE_BEGIN___:" ascii
        $a4 = "/api/v1/nodes/claim" ascii
        $a5 = "OCELLUS_NODE_TOKEN" ascii
        $a6 = "(PASS|SECRET|KEY|TOKEN|DSN|URL|HOST|USER|DB|REDIS|MONGO|MYSQL|PG|OSS|AWS|COS|MINIO)=" ascii
        $a7 = "Ocellus-Node-Release-SHA256" ascii
    condition:
        any of ($a1, $a3) or 2 of them
}

rule OA_Ocellus_install
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-17"
        description = "Ocellus node install script served without authentication by the console (GET /api/v1/nodes/install.sh)"
        reference = "https://www.offensive.agency/agent/ocellus"
    strings:
        $s1 = "ocellus-node install:" ascii
        $s2 = "OCELLUS_NODE_TOKEN is not set" ascii
        $s3 = "ocellus-node-release-sha256:" ascii
        $s4 = "/api/v1/nodes/release?os=" ascii
    condition:
        filesize < 16KB and 2 of them
}

rule OA_Ocellus_console
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-17"
        description = "Entry page of the Ocellus web console (apps/web/index.html or web/index.html of an installation)"
        reference = "https://www.offensive.agency/agent/ocellus"
    strings:
        $t = "<title id=\"ocellus-title\">Ocellus</title>" ascii
        $i = "\"@ocellus/design\"" ascii
    condition:
        filesize < 64KB and $t and $i
}

rule OA_Ocellus_expkit
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-17"
        description = "Ocellus Expkit rules (exploit verification containers): User-Agent and oke markers"
        reference = "https://www.offensive.agency/agent/ocellus"
    strings:
        $u1 = "Ocellus-Okexpkit/CVE-" ascii
        $u2 = "\"X-OKE-\"" ascii
        $m1 = "EXPKIT_EXPORT_PORT_" ascii
        $m2 = "\"----oke\"" ascii
        $m3 = "/tmp/oke-cf-" ascii
        $m4 = "oke-canary" ascii
        $m5 = "\"oke_\"" ascii
    condition:
        filesize < 2MB and (any of ($u*) or 2 of ($m*))
}
