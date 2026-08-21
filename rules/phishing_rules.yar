/*
    phishing_rules.yar
    Ruleset YARA dasar untuk scan attachment email phishing.
    Fokus: indikator umum (bukan signature malware spesifik) -
    macro berbahaya, script obfuscated, embedded executable, dsb.
    Silakan tambah/ubah rule sesuai kebutuhan tim kamu.
*/

rule Suspicious_Office_Macro_Keywords
{
    meta:
        description = "Office document mengandung keyword macro yang sering dipakai untuk auto-execute / download payload"
        severity = "medium"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "AutoExec" nocase
        $auto3 = "Document_Open" nocase
        $auto4 = "Workbook_Open" nocase
        $shell1 = "Shell(" nocase
        $shell2 = "WScript.Shell" nocase
        $net1 = "URLDownloadToFile" nocase
        $net2 = "Microsoft.XMLHTTP" nocase
        $ps1 = "powershell" nocase
    condition:
        2 of them
}

rule Suspicious_PowerShell_Encoded_Command
{
    meta:
        description = "Mengandung PowerShell dengan encoded/obfuscated command, umum dipakai payload dropper"
        severity = "high"
    strings:
        $enc1 = "-EncodedCommand" nocase
        $enc2 = "-enc " nocase
        $bypass = "-ExecutionPolicy Bypass" nocase
        $hidden = "-WindowStyle Hidden" nocase
        $iex = "IEX(" nocase
        $invoke = "Invoke-Expression" nocase
    condition:
        any of them
}

rule Embedded_Executable_MZ_Header
{
    meta:
        description = "File mengandung MZ header (indikasi ada executable Windows PE tersembunyi di dalam file lain)"
        severity = "high"
    strings:
        $mz = { 4D 5A 90 00 03 00 00 00 }
    condition:
        $mz
}

rule Suspicious_JS_Obfuscation
{
    meta:
        description = "JavaScript/HTML dengan pola obfuscation umum (eval, unescape, fromCharCode berantai)"
        severity = "medium"
    strings:
        $eval = "eval(" nocase
        $unescape = "unescape(" nocase
        $charcode = "fromCharCode" nocase
        $doc_write = "document.write(unescape" nocase
    condition:
        2 of them
}

rule Suspicious_Double_Extension
{
    meta:
        description = "Nama file mengandung double extension yang umum dipakai untuk menyamarkan executable (misal invoice.pdf.exe)"
        severity = "high"
    strings:
        $ext1 = ".pdf.exe" nocase
        $ext2 = ".doc.exe" nocase
        $ext3 = ".xls.exe" nocase
        $ext4 = ".jpg.exe" nocase
        $ext5 = ".txt.exe" nocase
        $ext6 = ".pdf.scr" nocase
        $ext7 = ".doc.scr" nocase
    condition:
        any of them
}

rule Suspicious_LNK_Or_Script_In_Archive
{
    meta:
        description = "Indikasi file .lnk atau script (.vbs/.js/.hta) yang sering disisipkan di archive phishing"
        severity = "medium"
    strings:
        $lnk = ".lnk" nocase
        $vbs = ".vbs" nocase
        $hta = ".hta" nocase
        $wsf = ".wsf" nocase
    condition:
        any of them
}
