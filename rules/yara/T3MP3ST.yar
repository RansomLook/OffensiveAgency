rule IAPENTEST_T3MP3ST_outil
{
    meta:
        author = "RansomLook Team"
        date = "2026-11-24"
        description = "Sources of T3MP3ST"
        reference = "https://www.offensive.agency/agent/t3mp3st"
    strings:
        $a1 = "T3MP3ST-JS/1.0" ascii
        $a2 = "T3MP3ST-OSINT/1.0" ascii
        $a3 = "T3MP3ST/1.0 threat-feed-ingestion" ascii
    condition:
        filesize < 5MB and any of them
}
