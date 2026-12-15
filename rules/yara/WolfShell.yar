rule OA_WolfShell_webshell_defaut
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-14"
        description = "WolfShell webshell with the default AES key (derived from the password WolfShell): ASPX, ASHX, in-memory, C# or PowerShell backdoor, compiled binary"
        reference = "https://www.offensive.agency/agent/wolfshell"
    strings:
        $k = "ca63457538b9b1e0" ascii wide
        $a1 = "CreateInstance(\"K\")" ascii
        $a2 = "Cookies.Count" ascii
        $a3 = "HttpListener" ascii wide
        $a4 = "RijndaelManaged" ascii wide
    condition:
        filesize < 2MB and $k and any of ($a*)
}

rule OA_WolfShell_webshell_variante
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-14"
        description = "ASP.NET webshell that decrypts the request body and loads it as an assembly: structure of WolfShell and of its AI-rewritten variants (shell/aspx, shell/ashx, shell/mem), shared with other .NET webshell managers"
        reference = "https://www.offensive.agency/agent/wolfshell"
    strings:
        $d1 = "<%@ Page" ascii nocase
        $d2 = "<%@ WebHandler" ascii nocase
        $c1 = "Rijndael" ascii
        $c2 = "Aes" ascii
        $c3 = "SymmetricAlgorithm" ascii
        $c4 = "CryptoStream" ascii
        $l1 = "Assembly.Load" ascii
        $l2 = ".Load(" ascii
        $l3 = "\"Load\"" ascii
        $l4 = /'L',\s*'o',\s*'a',\s*'d'/
        $i1 = "InputStream" ascii
        $i2 = "BinaryRead" ascii
        $g1 = "Cookies" ascii
        $g2 = "Assembly" ascii
    condition:
        filesize < 16KB and 1 of ($d*) and 1 of ($c*) and 1 of ($l*) and 1 of ($i*) and 1 of ($g*)
}

rule OA_WolfShell_porte_derobee
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-14"
        description = "WolfShell direct backdoor (shell/wolf.cs, shell/wolf.ps1, wolf.exe): HttpListener on http://+:8080/wolfshell/"
        reference = "https://www.offensive.agency/agent/wolfshell"
    strings:
        $u = "http://+:8080/wolfshell/" ascii wide
    condition:
        filesize < 2MB and $u
}

rule OA_WolfShell_outils
{
    meta:
        author = "RansomLook Team"
        date = "2026-12-14"
        description = "WolfShell operator tools: wshell.exe and WolfShellMCP.exe unpacked or in memory, wmcp.py, shell.xml webshell list, AIbyssWolf.exe client (original name Pontus.exe)"
        reference = "https://www.offensive.agency/agent/wolfshell"
    strings:
        $ua = "Mozilla/5.0 (Windows NT 11; rv:107.0) Gecko/20100101 Firefox/107.0)" ascii
        $m1 = "WolfShell MCP 3.4" ascii
        $m2 = "WolfShell API Listener at" ascii
        $m3 = "WOLFSHELL_API" ascii
        $m4 = "FastMCP(\"WolfShell MCP 1.0\")" ascii
        $m5 = "github.com/0x7556/wolfshell" ascii
        $x1 = "<Pontus>" ascii
        $x2 = "<webshell id=" ascii
        $p1 = "Pontus.exe" wide
        $p2 = ".themida" ascii
    condition:
        filesize < 20MB and ($ua or 2 of ($m*) or all of ($x*) or (uint16(0) == 0x5A4D and all of ($p*)))
}
