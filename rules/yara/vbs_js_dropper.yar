/*
 * VBS/JS dropper & downloader scripts.
 */

rule Vbs_Js_Dropper {
    meta:
        description = "VBS/JS dropper & downloader script patterns"
        author = "SMAHG Rule Team"
        family = "script-dropper"
        severity = "HIGH"
        tags = "script vbs js dropper downloader"
    strings:
        $a1 = "CreateObject(\"MSXML2.XMLHTTP\")" ascii wide nocase
        $a2 = "CreateObject(\"WScript.Shell\")" ascii wide nocase
        $a3 = "CreateObject(\"ADODB.Stream\")" ascii wide nocase
        $a4 = "CreateObject(\"Scripting.FileSystemObject\")" ascii wide nocase
        $b1 = "wscript.sleep" ascii wide nocase
        $b2 = "regwrite" ascii wide nocase
        $b3 = ".run(" ascii wide nocase
        $b4 = "adsavefile" ascii wide nocase
        $b5 = "shell.application" ascii wide nocase
    condition:
        2 of ($a*) or (1 of ($a*) and 2 of ($b*))
}
