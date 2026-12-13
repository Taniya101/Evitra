rule UPX_Packed_Executable
{
    meta:
        description = "Executable packed with UPX - common way to hide malware from static analysis"
        severity = "medium"
    strings:
        $upx0 = "UPX0"
        $upx1 = "UPX1"
        $upx_sig = "UPX!"
    condition:
        (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F) and 2 of them
}
