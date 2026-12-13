rule EICAR_Test_File
{
    meta:
        description = "EICAR anti-virus test string (harmless, used to test scanners)"
        severity = "info"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}
