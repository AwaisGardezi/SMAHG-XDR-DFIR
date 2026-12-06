#!/usr/bin/env python3
"""SMAHG core YARA signature set — one-shot generator (idempotent).

Writes the curated malware family/class rules into ``rules/yara/``. Every rule
is plain-string based (no ``pe.``/``math.`` modules) so it compiles on the
native yara-x engine the platform ships. Re-running overwrites these files with
the same content; user-authored rules and ``community/`` rules are untouched.

Usage:
    .venv\\Scripts\\python.exe scripts\\seed_core_rules.py
"""
from __future__ import annotations

from pathlib import Path

RULES_DIR = Path(__file__).resolve().parents[1] / "rules" / "yara"

HDR = '/*\n * {desc}\n */\n'

RULES: dict[str, str] = {}


def add(fname: str, desc: str, body: str) -> None:
    RULES[fname] = HDR.format(desc=desc) + body


# ------------------------------------------------------------------ stealers
add("agenttesla.yar", "AgentTesla / OriginLogger keylogger and credential stealer.", r'''
rule AgentTesla_Stealer {
    meta:
        description = "AgentTesla / OriginLogger keylogger indicators"
        author = "SMAHG Rule Team"
        family = "agenttesla"
        severity = "CRITICAL"
        tags = "stealer keylogger agenttesla originlogger"
        reference = "https://attack.mitre.org/software/S0367/"
    strings:
        $a1 = "AgentTesla" ascii wide nocase
        $a2 = "Keyword_logger" ascii wide nocase
        $a3 = "\\Telegram Desktop\\tdata" ascii wide nocase
        $a4 = "mail settings" ascii wide nocase
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall" ascii wide
        $b2 = "ScreenLogger" ascii wide nocase
        $b3 = "ClipboardLogger" ascii wide nocase
        $b4 = "keyboard_hook" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (3 of ($a*) or (2 of ($a*) and 2 of ($b*)))
}
''')
add("redline.yar", "RedLine info-stealer.", r'''
rule RedLine_Stealer {
    meta:
        description = "RedLine password/cookie stealer indicators"
        author = "SMAHG Rule Team"
        family = "redline"
        severity = "CRITICAL"
        tags = "stealer redline credentials"
    strings:
        $a1 = "RedLine" ascii wide nocase
        $a2 = "RestorePoint_Enabled" ascii wide
        $b1 = "Select * From Win32_Bios" ascii wide nocase
        $b2 = "winmgmts:\\\\root\\securitycenter2" ascii wide nocase
        $b3 = "GetGeolocationFromIP" ascii wide nocase
        $b4 = "UpdateSqliteDatabase" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
''')

add("lumma.yar", "Lumma (LummaC2) Stealer.", r'''
rule Lumma_Stealer {
    meta:
        description = "Lumma Stealer (LummaC2) indicators"
        author = "SMAHG Rule Team"
        family = "lumma"
        severity = "CRITICAL"
        tags = "stealer lumma lummac2"
    strings:
        $a1 = "Lumma" ascii wide nocase
        $a2 = "lummac2" ascii wide nocase
        $a3 = "GateDns" ascii wide nocase
        $b1 = "Login Data" ascii wide nocase
        $b2 = "Local Extension Settings" ascii wide nocase
        $b3 = "Wallets" ascii wide nocase
        $b4 = "SoftWare\\Apple Computer, Inc." ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
''')

add("stealc.yar", "StealC info-stealer.", r'''
rule StealC_Stealer {
    meta:
        description = "StealC stealer indicators"
        author = "SMAHG Rule Team"
        family = "stealc"
        severity = "CRITICAL"
        tags = "stealer stealc"
    strings:
        $a1 = "stealc" ascii wide nocase
        $a2 = "Discord\\Local Storage" ascii wide nocase
        $b1 = "vital information" ascii wide nocase
        $b2 = "Grabber" ascii wide nocase
        $b3 = "steam_path" ascii wide nocase
        $b4 = "system_info" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
''')

add("vidar.yar", "Vidar stealer.", r'''
rule Vidar_Stealer {
    meta:
        description = "Vidar stealer indicators"
        author = "SMAHG Rule Team"
        family = "vidar"
        severity = "CRITICAL"
        tags = "stealer vidar"
    strings:
        $a1 = "VIDAR" ascii wide nocase
        $a2 = "\\Vidar\\" ascii wide
        $a3 = "Default\\Login Data" ascii wide nocase
        $b1 = "chrome_default_profile" ascii wide nocase
        $b2 = "firefox_default_profile" ascii wide nocase
        $b3 = "wallet_default_profile" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')
add("raccoon.yar", "Raccoon Stealer.", r'''
rule Raccoon_Stealer {
    meta:
        description = "Raccoon Stealer indicators"
        author = "SMAHG Rule Team"
        family = "raccoon"
        severity = "CRITICAL"
        tags = "stealer raccoon"
    strings:
        $a1 = "raccoon" ascii wide nocase
        $a2 = "Password\\Login Data" ascii wide nocase
        $b1 = "Browsers" ascii wide nocase
        $b2 = "SystemInfo" ascii wide nocase
        $b3 = "CryptedStrings" ascii wide nocase
        $b4 = "soft_corpus" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
''')

add("azorult.yar", "AZORult stealer/loader.", r'''
rule AZORult_Stealer {
    meta:
        description = "AZORult stealer indicators"
        author = "SMAHG Rule Team"
        family = "azorult"
        severity = "CRITICAL"
        tags = "stealer azorult loader"
    strings:
        $a1 = "AZORULT" ascii wide nocase
        $a2 = "NewBuild" ascii wide nocase
        $a3 = "saltedhash" ascii wide nocase
        $b1 = "Winlogon" ascii wide nocase
        $b2 = "chrome.dll" ascii wide nocase
        $b3 = "frmLocateUsr" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')

add("formbook.yar", "Formbook / XLoader form-grabber.", r'''
rule Formbook_Stealer {
    meta:
        description = "Formbook / XLoader form-grabbing stealer"
        author = "SMAHG Rule Team"
        family = "formbook"
        severity = "CRITICAL"
        tags = "stealer formbook xloader keylogger"
    strings:
        $a1 = "formbook" ascii wide nocase
        $a2 = "FormGrabber" ascii wide nocase
        $a3 = "cococ" ascii wide nocase
        $b1 = "SharedZlib" ascii wide nocase
        $b2 = "xx-fourteen-percent-hhd" ascii wide nocase
        $b3 = "\\cache\\dirty" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')

add("lokibot.yar", "LokiBot credential stealer.", r'''
rule LokiBot_Stealer {
    meta:
        description = "LokiBot credential stealer indicators"
        author = "SMAHG Rule Team"
        family = "lokibot"
        severity = "CRITICAL"
        tags = "stealer lokibot"
        reference = "https://attack.mitre.org/software/S0440/"
    strings:
        $a1 = "lokibot" ascii wide nocase
        $a2 = "cmd.exe /c ping 1.2.3.4" ascii wide
        $b1 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Explorer" ascii wide
        $b2 = "GetAsyncKeyState" ascii
        $b3 = "\\Data\\login data" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
''')

add("snake_keylogger.yar", "Snake Keylogger (.NET).", r'''
rule Snake_Keylogger {
    meta:
        description = "Snake Keylogger (.NET) indicators"
        author = "SMAHG Rule Team"
        family = "snake-keylogger"
        severity = "HIGH"
        tags = "keylogger snake"
    strings:
        $a1 = "KeyLog" ascii wide nocase
        $a2 = "TimerCounter" ascii wide nocase
        $a3 = "smtp.gmail.com" ascii wide nocase
        $a4 = "ReceivePassword" ascii wide nocase
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $b2 = "My.Settings" ascii wide nocase
        $b3 = "SetSystemStartTime" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (3 of ($a*) or (2 of ($a*) and 2 of ($b*)))
}
''')
# ---------------------------------------------------------------------- RATs
add("asyncrat.yar", "AsyncRAT remote access trojan.", r'''
rule AsyncRAT {
    meta:
        description = "AsyncRAT remote access trojan (C# client)"
        author = "SMAHG Rule Team"
        family = "asyncrat"
        severity = "CRITICAL"
        tags = "rat asyncrat c2"
    strings:
        $a1 = "AsyncRAT" ascii wide nocase
        $a2 = "ClientPlugin" ascii wide nocase
        $a3 = "AesEncryption" ascii wide nocase
        $a4 = "SendPerformance" ascii wide nocase
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $b2 = "svchost.exe" ascii wide nocase
        $b3 = "getDisk" ascii wide nocase
        $b4 = "InitializeClient" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
''')

add("njrat.yar", "njRAT (Bladabindi) remote access trojan.", r'''
rule NjRAT {
    meta:
        description = "njRAT / Bladabindi RAT indicators"
        author = "SMAHG Rule Team"
        family = "njrat"
        severity = "CRITICAL"
        tags = "rat njrat bladabindi c2"
    strings:
        $a1 = "njRAT" ascii wide nocase
        $a2 = "bladabindi" ascii wide nocase
        $a3 = "COMMFactory" ascii wide nocase
        $a4 = "NETIOcean" ascii wide nocase
        $a5 = "MigrationWizard" ascii wide nocase
        $a6 = "cdc_" ascii wide
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $b2 = "osk.exe" ascii wide nocase
        $b3 = "[End of]" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')

add("quasar.yar", "Quasar RAT.", r'''
rule Quasar_RAT {
    meta:
        description = "Quasar RAT indicators"
        author = "SMAHG Rule Team"
        family = "quasar"
        severity = "CRITICAL"
        tags = "rat quasar quasarrat c2"
    strings:
        $a1 = "Quasar" ascii wide nocase
        $a2 = "ClientConfiguration" ascii wide nocase
        $a3 = "Install-Client" ascii wide nocase
        $a4 = "SubDirName" ascii wide nocase
        $b1 = "TaskScheduler" ascii wide nocase
        $b2 = "AddTask" ascii wide nocase
        $b3 = "msg" ascii wide nocase
        $b4 = "GetStartupFolder" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
''')

add("remcos.yar", "Remcos RAT.", r'''
rule Remcos_RAT {
    meta:
        description = "Remcos remote control RAT indicators"
        author = "SMAHG Rule Team"
        family = "remcos"
        severity = "CRITICAL"
        tags = "rat remcos c2"
    strings:
        $a1 = "Remcos" ascii wide nocase
        $a2 = "remcos_" ascii wide
        $a3 = "VH Restoration Wizard" ascii wide nocase
        $a4 = "Restart in MS-DOS mode" ascii wide nocase
        $b1 = "Software\\Remcos-" ascii wide
        $b2 = "exepath" ascii wide nocase
        $b3 = "grc CONNECTION" ascii wide nocase
        $b4 = "kelogger" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')

add("nanocore.yar", "NanoCore RAT.", r'''
rule NanoCore_RAT {
    meta:
        description = "NanoCore RAT indicators"
        author = "SMAHG Rule Team"
        family = "nanocore"
        severity = "CRITICAL"
        tags = "rat nanocore c2"
    strings:
        $a1 = "NanoCore" ascii wide nocase
        $a2 = "ClientPlugin" ascii wide nocase
        $a3 = "SurveillanceEx" ascii wide nocase
        $a4 = "Persistence" ascii wide nocase
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $b2 = "nanocore.dat" ascii wide nocase
        $b3 = "BuildClient" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')

add("darkcomet.yar", "DarkComet RAT.", r'''
rule DarkComet_RAT {
    meta:
        description = "DarkComet RAT indicators"
        author = "SMAHG Rule Team"
        family = "darkcomet"
        severity = "CRITICAL"
        tags = "rat darkcomet c2"
    strings:
        $a1 = "DarkComet" ascii wide nocase
        $a2 = "FWB" ascii wide
        $a3 = "MUTEX" ascii wide nocase
        $a4 = "SCKeyLog" ascii wide nocase
        $a5 = "K100" ascii wide
        $b1 = "Software\\DC3_FEXEC" ascii wide
        $b2 = "DelBehind" ascii wide nocase
        $b3 = "Grabber" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')

add("netwire.yar", "NetWire remote control trojan.", r'''
rule NetWire_RAT {
    meta:
        description = "NetWire remote control trojan indicators"
        author = "SMAHG Rule Team"
        family = "netwire"
        severity = "CRITICAL"
        tags = "rat netwire c2"
    strings:
        $a1 = "NetWire" ascii wide nocase
        $a2 = "hostkey" ascii wide nocase
        $a3 = "Install Directory" ascii wide nocase
        $b1 = "Software\\NetWire" ascii wide
        $b2 = "hkcu" ascii wide nocase
        $b3 = "Connection" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')
# ------------------------------------------------------------ banking trojans
add("zeus.yar", "Zeus / ZeusVM banking trojan.", r'''
rule Zeus_Banking_Trojan {
    meta:
        description = "Zeus banking trojan indicators"
        author = "SMAHG Rule Team"
        family = "zeus"
        severity = "CRITICAL"
        tags = "banking_trojan zeus"
    strings:
        $a1 = "zeus" ascii wide nocase
        $a2 = "Software\\Microsoft\\Windows NT\\CurrentVersion" ascii wide
        $a3 = "config.txt" ascii wide nocase
        $a4 = "ntldr" ascii wide nocase
        $b1 = "ws2_32.dll" ascii wide nocase
        $b2 = "NtUnmapViewOfSection" ascii wide
        $b3 = "GetAsyncKeyState" ascii
        $b4 = "VirtualAllocEx" ascii
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 3 of ($b*))
}
''')

add("qakbot.yar", "QakBot (Qbot) banking trojan / loader.", r'''
rule QakBot {
    meta:
        description = "QakBot (Qbot) banking trojan / loader"
        author = "SMAHG Rule Team"
        family = "qakbot"
        severity = "CRITICAL"
        tags = "banking_trojan qakbot qbot loader"
    strings:
        $a1 = "qakbot" ascii wide nocase
        $a2 = "qwertyuiopasdfghjklzxcvbnm" ascii
        $a3 = "Microsoft Corporation" ascii wide
        $a4 = "kernel32.dll" ascii
        $b1 = "\\\\[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}\\.[0-9]{1,3}" ascii
        $b2 = "Global\\\\%s" ascii wide
        $b3 = "POST /" ascii wide
        $b4 = "User-Agent: " ascii wide
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 3 of ($b*))
}
''')

add("icedid.yar", "IcedID (Bokbot) banking trojan.", r'''
rule IcedID {
    meta:
        description = "IcedID (Bokbot) banking trojan indicators"
        author = "SMAHG Rule Team"
        family = "icedid"
        severity = "CRITICAL"
        tags = "banking_trojan icedid bokbot"
    strings:
        $a1 = "icedid" ascii wide nocase
        $a2 = "RewrittenHistory" ascii wide nocase
        $a3 = "browser_data" ascii wide nocase
        $a4 = "Chrome\\User Data" ascii wide nocase
        $b1 = "GAMING\_" ascii wide
        $b2 = "ntdll.dll" ascii
        $b3 = "cmd.exe /c ping -n 3 127.0.0.1" ascii wide
        $b4 = "TLS" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
''')

add("trickbot.yar", "TrickBot banking trojan / loader.", r'''
rule TrickBot {
    meta:
        description = "TrickBot banking trojan / module loader"
        author = "SMAHG Rule Team"
        family = "trickbot"
        severity = "CRITICAL"
        tags = "banking_trojan trickbot loader"
    strings:
        $a1 = "trickbot" ascii wide nocase
        $a2 = "TRICKBOT" ascii wide nocase
        $a3 = "worming" ascii wide nocase
        $a4 = "pwgrab" ascii wide nocase
        $a5 = "background.dat" ascii wide nocase
        $b1 = "data\\pw.dat" ascii wide nocase
        $b2 = "\\\\pipe\\" ascii wide
        $b3 = "cmd.exe /c schtasks /create" ascii wide
        $b4 = "Runtime_Executor" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
''')

add("dridex.yar", "Dridex banking trojan.", r'''
rule Dridex {
    meta:
        description = "Dridex banking trojan indicators"
        author = "SMAHG Rule Team"
        family = "dridex"
        severity = "CRITICAL"
        tags = "banking_trojan dridex"
    strings:
        $a1 = "dridex" ascii wide nocase
        $a2 = "refunctor" ascii wide nocase
        $a3 = "GetWin32OperatingSystem" ascii wide nocase
        $a4 = "OleInitialize" ascii
        $b1 = "netapi32.dll" ascii
        $b2 = "KiUserExceptionDispatcher" ascii
        $b3 = "InternetCrackUrlA" ascii
        $b4 = "ChangeWindowMessageFilter" ascii
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 3 of ($b*))
}
''')

add("danabot.yar", "DanaBot banking trojan.", r'''
rule DanaBot {
    meta:
        description = "DanaBot banking trojan indicators"
        author = "SMAHG Rule Team"
        family = "danabot"
        severity = "CRITICAL"
        tags = "banking_trojan danabot"
    strings:
        $a1 = "danabot" ascii wide nocase
        $a2 = "HNKS" ascii wide
        $a3 = "CryptDecrypt" ascii
        $a4 = "GetSystemMetrics" ascii
        $b1 = "Adobe" ascii wide
        $b2 = "x64" ascii wide
        $b3 = "SOFTWARE\\Microsoft\\Windows\\CurrentVersion" ascii wide
        $b4 = "GetUserNameA" ascii
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 3 of ($b*))
}
''')

add("zloader.yar", "ZLoader / Terdot banking trojan.", r'''
rule ZLoader {
    meta:
        description = "ZLoader (Zebrocy/Terdot) banking trojan"
        author = "SMAHG Rule Team"
        family = "zloader"
        severity = "CRITICAL"
        tags = "banking_trojan zloader terdot"
    strings:
        $a1 = "zloader" ascii wide nocase
        $a2 = "MSYS2" ascii wide nocase
        $a3 = "ntshrui.dll" ascii wide nocase
        $a4 = "Chrome\\User Data" ascii wide nocase
        $b1 = "spoolss.dll" ascii wide nocase
        $b2 = "Application Initialization" ascii wide nocase
        $b3 = "User Data\\Default\\Preferences" ascii wide nocase
        $b4 = "cmd.exe /c taskkill" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
''')
# ---------------------------------------------------------------- ransomware
add("lockbit.yar", "LockBit ransomware.", r'''
rule LockBit_Ransomware {
    meta:
        description = "LockBit ransomware indicators"
        author = "SMAHG Rule Team"
        family = "lockbit"
        severity = "CRITICAL"
        tags = "ransomware lockbit"
    strings:
        $a1 = "lockbit" ascii wide nocase
        $a2 = "RestorePoint" ascii wide nocase
        $a3 = "shadow copies" ascii wide nocase
        $a4 = "vssadmin" ascii wide nocase
        $a5 = "wbadmin" ascii wide nocase
        $b1 = "vssadmin delete shadows /all /quiet" ascii wide
        $b2 = "bcdedit /set recoveryenabled no" ascii wide
        $b3 = "wevtutil cl" ascii wide
        $b4 = "cmd.exe /c" ascii wide
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
''')

add("conti.yar", "Conti ransomware.", r'''
rule Conti_Ransomware {
    meta:
        description = "Conti ransomware indicators"
        author = "SMAHG Rule Team"
        family = "conti"
        severity = "CRITICAL"
        tags = "ransomware conti"
    strings:
        $a1 = "conti" ascii wide nocase
        $a2 = "vssadmin.exe Delete Shadows /all /quiet" ascii wide nocase
        $a3 = "bcdedit.exe /set recoveryenabled No" ascii wide nocase
        $a4 = "wevtutil.exe cl" ascii wide nocase
        $b1 = "esentutl.exe" ascii wide nocase
        $b2 = "shutdown.exe /r /f /t" ascii wide nocase
        $b3 = "icacls" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')

add("revil.yar", "REvil / Sodinokibi ransomware.", r'''
rule Revil_Ransomware {
    meta:
        description = "REvil / Sodinokibi ransomware indicators"
        author = "SMAHG Rule Team"
        family = "revil"
        severity = "CRITICAL"
        tags = "ransomware revil sodinokibi"
    strings:
        $a1 = "revil" ascii wide nocase
        $a2 = "sodinokibi" ascii wide nocase
        $a3 = "GRAND GAME OVER" ascii wide nocase
        $b1 = "vssadmin delete shadows /all /quiet" ascii wide nocase
        $b2 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $b3 = "Global\\\\LS_Preferred" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')
add("blackcat.yar", "BlackCat / ALPHV ransomware (Rust).", r'''
rule BlackCat_Ransomware {
    meta:
        description = "BlackCat (ALPHV) Rust ransomware"
        author = "SMAHG Rule Team"
        family = "blackcat"
        severity = "CRITICAL"
        tags = "ransomware blackcat alphv"
    strings:
        $a1 = "alphv" ascii wide nocase
        $a2 = "RECOVERY" ascii wide nocase
        $a3 = "CREATE_FAILED" ascii wide nocase
        $b1 = "vssadmin delete shadows /all /quiet" ascii wide nocase
        $b2 = "shutdown.exe /r /f /t" ascii wide nocase
        $b3 = "esentutl.exe" ascii wide nocase
        $b4 = "bcdedit /set recoveryenabled no" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')

add("blackbasta.yar", "Black Basta ransomware.", r'''
rule BlackBasta_Ransomware {
    meta:
        description = "Black Basta ransomware indicators"
        author = "SMAHG Rule Team"
        family = "blackbasta"
        severity = "CRITICAL"
        tags = "ransomware blackbasta"
    strings:
        $a1 = "blackbasta" ascii wide nocase
        $a2 = "Restart-Computer -Force" ascii wide nocase
        $a3 = "vssadmin delete shadows /all" ascii wide nocase
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
        $b2 = "Remove-ItemProperty" ascii wide nocase
        $b3 = "Get-ChildItem -Path" ascii wide nocase
        $b4 = "del /f /q" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')

add("ryuk.yar", "Ryuk ransomware.", r'''
rule Ryuk_Ransomware {
    meta:
        description = "Ryuk ransomware indicators"
        author = "SMAHG Rule Team"
        family = "ryuk"
        severity = "CRITICAL"
        tags = "ransomware ryuk"
    strings:
        $a1 = "RYUK" ascii wide nocase
        $a2 = "Ryuk" ascii wide nocase
        $a3 = "RDPapikey" ascii wide nocase
        $b1 = "net stop" ascii wide nocase
        $b2 = "vssadmin delete shadows /all /quiet" ascii wide nocase
        $b3 = "icacls" ascii wide nocase
        $b4 = "cmd.exe /c" ascii wide
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
''')

add("akira.yar", "Akira ransomware.", r'''
rule Akira_Ransomware {
    meta:
        description = "Akira ransomware indicators"
        author = "SMAHG Rule Team"
        family = "akira"
        severity = "CRITICAL"
        tags = "ransomware akira"
    strings:
        $a1 = "akira" ascii wide nocase
        $a2 = "WindowsUpdateProxy" ascii wide nocase
        $b1 = "vssadmin delete shadows /all /quiet" ascii wide nocase
        $b2 = "wevtutil cl" ascii wide nocase
        $b3 = "Get-ChildItem" ascii wide nocase
        $b4 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')

add("clop.yar", "Cl0p (TA505) ransomware.", r'''
rule Clop_Ransomware {
    meta:
        description = "Cl0p (TA505) ransomware indicators"
        author = "SMAHG Rule Team"
        family = "clop"
        severity = "CRITICAL"
        tags = "ransomware clop ta505"
    strings:
        $a1 = "Clop" ascii wide nocase
        $a2 = "CL0P" ascii wide nocase
        $a3 = "Global\\\\CL0P" ascii wide
        $b1 = "vssadmin delete shadows /all /quiet" ascii wide nocase
        $b2 = "bcdedit /set recoveryenabled no" ascii wide nocase
        $b3 = "wbadmin delete catalog -quiet" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')
# ------------------------------------------------------------ C2 frameworks
add("sliver.yar", "Sliver C2 (Go) implant.", r'''
rule Sliver_C2_Implant {
    meta:
        description = "Sliver C2 (Go) implant indicators"
        author = "SMAHG Rule Team"
        family = "sliver"
        severity = "CRITICAL"
        tags = "c2 sliver implant"
    strings:
        $a1 = "sliver" ascii wide nocase
        $a2 = "implant" ascii wide nocase
        $a3 = "Go build ID" ascii wide nocase
        $a4 = "encoding/json" ascii wide
        $b1 = "GetSystemDefaultLangID" ascii
        $b2 = "cmd.exe /c" ascii wide
        $b3 = "main.main" ascii wide nocase
        $b4 = "runtime.gopanic" ascii wide
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 3 of ($b*))
}
''')

add("havoc.yar", "Havoc C2 (Demon) implant.", r'''
rule Havoc_C2_Implant {
    meta:
        description = "Havoc C2 (Demon) implant indicators"
        author = "SMAHG Rule Team"
        family = "havoc"
        severity = "CRITICAL"
        tags = "c2 havoc demon implant"
    strings:
        $a1 = "havoc" ascii wide nocase
        $a2 = "Demon" ascii wide nocase
        $a3 = "SpoofThread" ascii wide nocase
        $a4 = "Sacrificial" ascii wide nocase
        $b1 = "NtOpenProcess" ascii
        $b2 = "RtlAllocateHeap" ascii
        $b3 = "NtProtectVirtualMemory" ascii
        $b4 = "LoadLibraryA" ascii
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
''')

add("brute_ratel.yar", "Brute Ratel C4 implant.", r'''
rule BruteRatel_C4 {
    meta:
        description = "Brute Ratel C4 implant indicators"
        author = "SMAHG Rule Team"
        family = "brute-ratel"
        severity = "CRITICAL"
        tags = "c2 brute_ratel implant"
    strings:
        $a1 = "brute ratel" ascii wide nocase
        $a2 = "bruteratel" ascii wide nocase
        $a3 = "C4 Core" ascii wide nocase
        $a4 = "tokengroup" ascii wide nocase
        $b1 = "NtAllocateVirtualMemory" ascii
        $b2 = "RtlNtStatusToDosError" ascii
        $b3 = "ZwQuerySystemInformation" ascii
        $b4 = "cmd.exe /c" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 3 of ($b*)))
}
''')

add("meterpreter.yar", "Metasploit Meterpreter payload.", r'''
rule Metasploit_Meterpreter {
    meta:
        description = "Metasploit Meterpreter / msfvenom payload indicators"
        author = "SMAHG Rule Team"
        family = "meterpreter"
        severity = "CRITICAL"
        tags = "c2 metasploit meterpreter"
    strings:
        $a1 = "meterpreter" ascii wide nocase
        $a2 = "msfvenom" ascii wide nocase
        $a3 = "reverse_tcp" ascii wide nocase
        $a4 = "bind_tcp" ascii wide nocase
        $a5 = "reversetcp" ascii wide nocase
        $b1 = "reverse_http" ascii wide nocase
        $b2 = "reverse_https" ascii wide nocase
        $b3 = "ReverseTcp" ascii wide nocase
        $b4 = "Windows 6.1" ascii wide
        $b5 = "Windows 10" ascii wide
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 1 of ($b*)))
}
''')

add("poshc2.yar", "PoshC2 / PowerShell Empire / Koadic stagers.", r'''
rule PowerShell_C2_Stager {
    meta:
        description = "PoshC2 / PowerShell Empire / Koadic stager patterns"
        author = "SMAHG Rule Team"
        family = "poshc2"
        severity = "CRITICAL"
        tags = "c2 poshc2 empire koadic powershell"
    strings:
        $a1 = "PoshC2" ascii wide nocase
        $a2 = "powershell -noP -sta -w 1 -enc " ascii wide nocase
        $a3 = "powershell.exe -ExecutionPolicy Bypass -File" ascii wide nocase
        $a4 = "IEX (New-Object Net.WebClient).DownloadString" ascii wide nocase
        $a5 = "DownloadString('http" ascii wide nocase
        $b1 = "rundll32.exe javascript:" ascii wide nocase
        $b2 = "Koadic" ascii wide nocase
        $b3 = "FromBase64String" ascii wide nocase
        $b4 = "certutil -urlcache -f http" ascii wide nocase
        $b5 = "bitsadmin /transfer" ascii wide nocase
    condition:
        2 of ($a*) or (1 of ($a*) and 2 of ($b*))
}
''')

# ------------------------------------------------------- credential / post-ex
add("mimikatz.yar", "Mimikatz credential dumper.", r'''
rule Mimikatz {
    meta:
        description = "Mimikatz credential dumping tool"
        author = "SMAHG Rule Team"
        family = "mimikatz"
        severity = "CRITICAL"
        tags = "credential_access mimikatz lsass"
        reference = "https://attack.mitre.org/software/S0002/"
    strings:
        $a1 = "mimikatz" ascii wide nocase
        $a2 = "gentilkiwi" ascii wide nocase
        $a3 = "SECPNG" ascii wide nocase
        $a4 = "sekurlsa::logonpasswords" ascii wide nocase
        $a5 = "lsadump::sam" ascii wide nocase
        $b1 = "lsass.exe" ascii wide nocase
        $b2 = "SeDebugPrivilege" ascii wide nocase
        $b3 = "wdigest" ascii wide nocase
        $b4 = "kerberos" ascii wide nocase
        $b5 = "MiniDumpWriteDump" ascii
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')

add("lazagne.yar", "LaZagne credential recovery tool.", r'''
rule LaZagne {
    meta:
        description = "LaZagne credential recovery tool"
        author = "SMAHG Rule Team"
        family = "lazagne"
        severity = "HIGH"
        tags = "credential_access lazagne"
    strings:
        $a1 = "lazagne" ascii wide nocase
        $a2 = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Shell Folders" ascii wide
        $a3 = "Chrome\\User Data\\Default\\Login Data" ascii wide nocase
        $b1 = "PasswordList" ascii wide nocase
        $b2 = "Unprotect" ascii wide nocase
        $b3 = "CryptUnprotectData" ascii
        $b4 = "sqlite3" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (1 of ($a*) and 2 of ($b*))
}
''')
# -------------------------------------------------- loaders / droppers / misc
add("generic_loader.yar", "Generic loader / dropper heuristics.", r'''
rule Generic_Loader_Dropper {
    meta:
        description = "Generic loader/dropper indicators (payload fetch + exec)"
        author = "SMAHG Rule Team"
        family = "loader"
        severity = "HIGH"
        tags = "loader dropper download"
    strings:
        $a1 = "URLDownloadToFileA" ascii
        $a2 = "URLDownloadToFileW" ascii
        $a3 = "InternetOpenUrlA" ascii
        $a4 = "WinHttpOpenRequest" ascii
        $a5 = "WinExec" ascii
        $a6 = "ShellExecuteA" ascii
        $a7 = "CreateProcessA" ascii
        $b1 = ".exe" ascii wide nocase
        $b2 = "http://" ascii wide nocase
        $b3 = "https://" ascii wide nocase
        $b4 = "GET " ascii wide
        $c1 = "wget " ascii wide nocase
        $c2 = "curl -" ascii wide nocase
        $c3 = "powershell -c" ascii wide nocase
        $c4 = "mshta http" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (3 of ($a*) and 2 of ($b*)) or 3 of ($c*)
}
''')

add("vbs_js_dropper.yar", "VBS/JS dropper & downloader scripts.", r'''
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
''')
add("html_phishing.yar", "HTML phishing / credential-harvest kit markers.", r'''
rule Html_Phishing_Kit {
    meta:
        description = "HTML phishing/credential-harvesting page markers"
        author = "SMAHG Rule Team"
        family = "phishing"
        severity = "MEDIUM"
        tags = "phishing html credentials"
    strings:
        $a1 = "office365" ascii wide nocase
        $a2 = "microsoftonline" ascii wide nocase
        $a3 = "verify your account" ascii wide nocase
        $a4 = "one-time password" ascii wide nocase
        $b1 = "action=\"post.php\"" ascii wide nocase
        $b2 = "action=\"login.php\"" ascii wide nocase
        $b3 = "seed phrase" ascii wide nocase
    condition:
        filesize < 3MB and 2 of ($a*) and 1 of ($b*)
}
''')

add("elf_linux_malware.yar", "Linux/ELF malware (generic backdoor/miner).", r'''
rule ELF_Linux_Malware {
    meta:
        description = "Generic Linux/ELF malware indicators"
        author = "SMAHG Rule Team"
        family = "elf-malware"
        severity = "HIGH"
        tags = "elf linux malware miner"
    strings:
        $elf = "\x7fELF"
        $a1 = "/tmp/" ascii
        $a2 = "chmod +x" ascii
        $a3 = "nohup " ascii
        $a4 = "setsid " ascii
        $a5 = "curl -s" ascii
        $a6 = "wget -q" ascii
        $b1 = "xmrig" ascii wide nocase
        $b2 = "stratum+tcp" ascii wide nocase
        $b3 = "/dev/shm" ascii
        $b4 = "/etc/rc.d" ascii
        $b5 = "crontab" ascii wide nocase
        $b6 = "kworker" ascii wide nocase
    condition:
        $elf at 0 and (2 of ($a*) or (1 of ($a*) and 2 of ($b*)))
}
''')

add("cryptominer.xmrig.yar", "XMRig-style cryptominer markers.", r'''
rule Xmrig_Miner {
    meta:
        description = "XMRig / cryptomining markers"
        author = "SMAHG Rule Team"
        family = "cryptominer"
        severity = "HIGH"
        tags = "cryptominer xmrig cryptojacking"
    strings:
        $a1 = "xmrig" ascii wide nocase
        $a2 = "stratum+tcp://" ascii wide nocase
        $a3 = "pool.minexmr.com" ascii wide nocase
        $a4 = "cryptonight" ascii wide nocase
        $b1 = "RandomX" ascii wide nocase
        $b2 = "cpu-mining" ascii wide nocase
        $b3 = "donate-level" ascii wide nocase
        $b4 = "NiceHash" ascii wide nocase
    condition:
        2 of ($a*) or (1 of ($a*) and 2 of ($b*))
}
''')

add("adware_pup.yar", "Adware / potentially-unwanted program (PUP) heuristics.", r'''
rule Adware_Pup_Heuristics {
    meta:
        description = "Adware / PUP behavioural markers"
        author = "SMAHG Rule Team"
        family = "adware"
        severity = "MEDIUM"
        tags = "adware pup"
    strings:
        $a1 = "browser hijack" ascii wide nocase
        $a2 = "homepage" ascii wide nocase
        $a3 = "search engine" ascii wide nocase
        $a4 = "toolbar" ascii wide nocase
        $b1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall" ascii wide
        $b2 = "shell open command" ascii wide nocase
        $b3 = "appinit_dlls" ascii wide nocase
        $b4 = "browser assistant" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (2 of ($a*) and 2 of ($b*))
}
''')

add("process_injection.yar", "Process injection / hollowing API patterns.", r'''
rule Process_Injection_Heuristics {
    meta:
        description = "Process injection / hollowing API patterns"
        author = "SMAHG Rule Team"
        family = "injection"
        severity = "HIGH"
        tags = "injection hollowing defence_evasion"
    strings:
        $a1 = "VirtualAllocEx" ascii
        $a2 = "WriteProcessMemory" ascii
        $a3 = "CreateRemoteThread" ascii
        $a4 = "NtUnmapViewOfSection" ascii
        $a5 = "NtCreateThreadEx" ascii
        $a6 = "SetThreadContext" ascii
        $b1 = "svchost.exe" ascii wide nocase
        $b2 = "notepad.exe" ascii wide nocase
        $b3 = "rundll32.exe" ascii wide nocase
        $c1 = "cmd /c" ascii wide nocase
        $c2 = "powershell" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and (4 of ($a*) or (3 of ($a*) and 1 of ($b*))) or (3 of ($a*) and 2 of ($c*))
}
''')

def main() -> int:
    RULES_DIR.mkdir(parents=True, exist_ok=True)
    for fname, body in RULES.items():
        (RULES_DIR / fname).write_text(body, encoding="utf-8")
        print(f"wrote {fname} ({len(body)} bytes)")
    print(f"total: {len(RULES)} rule file(s) in {RULES_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())