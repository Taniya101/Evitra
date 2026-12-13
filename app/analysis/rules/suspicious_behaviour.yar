rule Process_Injection_APIs
{
    meta:
        description = "Windows APIs used together for process injection"
        severity = "high"
    strings:
        $a = "VirtualAllocEx" ascii wide
        $b = "WriteProcessMemory" ascii wide
        $c = "CreateRemoteThread" ascii wide
        $d = "NtUnmapViewOfSection" ascii wide
    condition:
        3 of them
}

rule PowerShell_Encoded_Command
{
    meta:
        description = "PowerShell launched with an encoded or hidden command line"
        severity = "high"
    strings:
        $ps = "powershell" nocase ascii wide
        $enc1 = "-enc " nocase ascii wide
        $enc2 = "-encodedcommand" nocase ascii wide
        $hidden = "-w hidden" nocase ascii wide
        $bypass = "-ep bypass" nocase ascii wide
    condition:
        $ps and 2 of ($enc1, $enc2, $hidden, $bypass)
}

rule Ransom_Note_Text
{
    meta:
        description = "Wording typical of ransomware notes"
        severity = "high"
    strings:
        $a = "your files have been encrypted" nocase ascii wide
        $b = "decrypt your files" nocase ascii wide
        $c = "bitcoin" nocase ascii wide
        $d = "private key" nocase ascii wide
        $e = "tor browser" nocase ascii wide
    condition:
        $a or 3 of ($b, $c, $d, $e)
}

rule Credential_Stealer_Browser_Paths
{
    meta:
        description = "References to browser credential stores read by info-stealers"
        severity = "medium"
    strings:
        $a = "\\Google\\Chrome\\User Data\\Default\\Login Data" nocase ascii wide
        $b = "\\Mozilla\\Firefox\\Profiles" nocase ascii wide
        $c = "logins.json" nocase ascii wide
        $d = "Local State" ascii wide
    condition:
        2 of them
}
