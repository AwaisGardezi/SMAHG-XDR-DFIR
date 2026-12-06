"""Android-specific interpretation: permissions, components and API capability.

Two kinds of evidence live here:

* **Declared intent** - what the manifest *asks for* (permissions, exported
  components, debuggable, backup). Cheap for malware to over-declare, so every
  permission finding carries deliberately moderate confidence.
* **Observed capability** - what the DEX *actually references* (SMS APIs,
  accessibility services, dynamic class loading). Harder to fake without the
  code being able to do it, so these carry higher confidence.

Keeping them separate matters for the consensus verdict: a permission with no
API behind it is a lead, not a capability, and the report says so.

ATT&CK IDs are Mobile ATT&CK IDs (T14xx/T16xx) and are resolved against the
downloaded release by :mod:`app.services.autopsy.common`; nothing here invents
a technique name.
"""
from __future__ import annotations

from .common import add_finding

# --------------------------------------------------------------------------- #
# Permission catalogue
# --------------------------------------------------------------------------- #
#: severity reflects the privacy/abuse impact *if used*, not the likelihood the
#: app is malicious. Confidence for a declared permission is intentionally 0.55.
PERMISSIONS: dict[str, dict] = {
    "android.permission.SEND_SMS": {
        "label": "Send SMS",
        "severity": "HIGH",
        "description": "Can send premium-rate or mass text messages without further prompts.",
        "attack": ["T1582"],
    },
    "android.permission.READ_SMS": {
        "label": "Read SMS",
        "severity": "HIGH",
        "description": "Can read inbox messages, including one-time passcodes.",
        "attack": ["T1636.004"],
    },
    "android.permission.RECEIVE_SMS": {
        "label": "Receive SMS",
        "severity": "HIGH",
        "description": "Can intercept incoming messages, including OTP delivery.",
        "attack": ["T1636.004"],
    },
    "android.permission.RECEIVE_MMS": {
        "label": "Receive MMS",
        "severity": "MEDIUM",
        "description": "Can intercept multimedia messages.",
        "attack": ["T1636.004"],
    },
    "android.permission.READ_CONTACTS": {
        "label": "Read contacts",
        "severity": "HIGH",
        "description": "Can exfiltrate the address book for targeting and spam.",
        "attack": ["T1636.003"],
    },
    "android.permission.WRITE_CONTACTS": {
        "label": "Write contacts",
        "severity": "MEDIUM",
        "description": "Can modify or inject contact entries.",
        "attack": ["T1636.003"],
    },
    "android.permission.READ_CALL_LOG": {
        "label": "Read call log",
        "severity": "HIGH",
        "description": "Can read call history for profiling.",
        "attack": ["T1636.002"],
    },
    "android.permission.WRITE_CALL_LOG": {
        "label": "Write call log",
        "severity": "MEDIUM",
        "description": "Can alter call history to hide activity.",
        "attack": ["T1636.002"],
    },
    "android.permission.CALL_PHONE": {
        "label": "Place calls",
        "severity": "HIGH",
        "description": "Can dial premium numbers or call attacker infrastructure.",
        "attack": ["T1616"],
    },
    "android.permission.ANSWER_PHONE_CALLS": {
        "label": "Answer calls",
        "severity": "MEDIUM",
        "description": "Can answer incoming calls on the user's behalf.",
        "attack": ["T1616"],
    },
    "android.permission.PROCESS_OUTGOING_CALLS": {
        "label": "Intercept outgoing calls",
        "severity": "HIGH",
        "description": "Can observe and redirect outgoing calls.",
        "attack": ["T1616"],
    },
    "android.permission.READ_PHONE_STATE": {
        "label": "Read phone state",
        "severity": "MEDIUM",
        "description": "Can read device identifiers and call state.",
        "attack": ["T1426"],
    },
    "android.permission.READ_PHONE_NUMBERS": {
        "label": "Read phone numbers",
        "severity": "MEDIUM",
        "description": "Can read the device's own phone number and SIM details.",
        "attack": ["T1426"],
    },
    "android.permission.ACCESS_FINE_LOCATION": {
        "label": "Precise location",
        "severity": "HIGH",
        "description": "Can track the device's exact location.",
        "attack": ["T1430"],
    },
    "android.permission.ACCESS_COARSE_LOCATION": {
        "label": "Approximate location",
        "severity": "MEDIUM",
        "description": "Can approximate the device's location.",
        "attack": ["T1430"],
    },
    "android.permission.ACCESS_BACKGROUND_LOCATION": {
        "label": "Background location",
        "severity": "HIGH",
        "description": "Can track location while the app is not in use.",
        "attack": ["T1430"],
    },
    "android.permission.RECORD_AUDIO": {
        "label": "Record audio",
        "severity": "HIGH",
        "description": "Can record microphone audio, including calls and surroundings.",
        "attack": ["T1429"],
    },
    "android.permission.CAMERA": {
        "label": "Use camera",
        "severity": "HIGH",
        "description": "Can capture photos and video.",
        "attack": ["T1512"],
    },
    "android.permission.READ_EXTERNAL_STORAGE": {
        "label": "Read shared storage",
        "severity": "MEDIUM",
        "description": "Can read documents, photos and downloads on shared storage.",
        "attack": ["T1533"],
    },
    "android.permission.WRITE_EXTERNAL_STORAGE": {
        "label": "Write shared storage",
        "severity": "MEDIUM",
        "description": "Can modify files on shared storage.",
        "attack": ["T1533"],
    },
    "android.permission.MANAGE_EXTERNAL_STORAGE": {
        "label": "Manage all files",
        "severity": "HIGH",
        "description": "Broad file-system access granted through a special user prompt.",
        "attack": ["T1533"],
    },
    "android.permission.READ_MEDIA_IMAGES": {
        "label": "Read images",
        "severity": "HIGH",
        "description": "Can read every image on the device.",
        "attack": ["T1533"],
    },
    "android.permission.READ_MEDIA_VIDEO": {
        "label": "Read video",
        "severity": "HIGH",
        "description": "Can read every video on the device.",
        "attack": ["T1533"],
    },
    "android.permission.READ_MEDIA_AUDIO": {
        "label": "Read audio files",
        "severity": "MEDIUM",
        "description": "Can read every audio file on the device.",
        "attack": ["T1533"],
    },
    "android.permission.SYSTEM_ALERT_WINDOW": {
        "label": "Draw over other apps",
        "severity": "HIGH",
        "description": "Can overlay login screens - the standard banking-trojan phishing primitive.",
        "attack": ["T1417.002"],
    },
    "android.permission.BIND_ACCESSIBILITY_SERVICE": {
        "label": "Bind accessibility service",
        "severity": "CRITICAL",
        "description": "Accessibility services can read screen content and perform actions in other apps.",
        "attack": ["T1453", "T1417"],
    },
    "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE": {
        "label": "Read all notifications",
        "severity": "HIGH",
        "description": "Can read every notification, including message previews and OTP alerts.",
        "attack": ["T1517"],
    },
    "android.permission.BIND_DEVICE_ADMIN": {
        "label": "Device administrator",
        "severity": "HIGH",
        "description": "Can lock, wipe or alter device policy once activated.",
        "attack": ["T1626.001"],
    },
    "android.permission.REQUEST_INSTALL_PACKAGES": {
        "label": "Install other packages",
        "severity": "HIGH",
        "description": "Can prompt installation of additional APKs - a dropper primitive.",
        "attack": ["T1407"],
    },
    "android.permission.RECEIVE_BOOT_COMPLETED": {
        "label": "Start at boot",
        "severity": "MEDIUM",
        "description": "Can restart itself after reboot.",
        "attack": ["T1624.001"],
    },
    "android.permission.FOREGROUND_SERVICE": {
        "label": "Foreground service",
        "severity": "MEDIUM",
        "description": "Can keep a persistent notification-backed service alive.",
        "attack": ["T1541"],
    },
    "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS": {
        "label": "Ignore battery optimisation",
        "severity": "MEDIUM",
        "description": "Asks to be exempt from background execution limits.",
        "attack": ["T1541"],
    },
    "android.permission.PACKAGE_USAGE_STATS": {
        "label": "Usage statistics",
        "severity": "MEDIUM",
        "description": "Can enumerate which apps are used and when.",
        "attack": ["T1418"],
    },
    "android.permission.QUERY_ALL_PACKAGES": {
        "label": "Query all packages",
        "severity": "MEDIUM",
        "description": "Can enumerate every installed application.",
        "attack": ["T1418"],
    },
    "android.permission.GET_TASKS": {
        "label": "Get running tasks",
        "severity": "LOW",
        "description": "Can see foreground tasks.",
        "attack": ["T1424"],
    },
    "android.permission.READ_CALENDAR": {
        "label": "Read calendar",
        "severity": "HIGH",
        "description": "Can read all calendar entries and meeting details.",
        "attack": ["T1636.001"],
    },
    "android.permission.WRITE_CALENDAR": {
        "label": "Write calendar",
        "severity": "MEDIUM",
        "description": "Can inject calendar events.",
        "attack": ["T1636.001"],
    },
    "android.permission.READ_LOGS": {
        "label": "Read system logs",
        "severity": "HIGH",
        "description": "Can read log buffers that may contain credentials and tokens.",
        "attack": ["T1413"],
    },
    "android.permission.DISABLE_KEYGUARD": {
        "label": "Disable keyguard",
        "severity": "HIGH",
        "description": "Can dismiss the lock screen in some Android versions.",
        "attack": ["T1461"],
    },
    "android.permission.MOUNT_UNMOUNT_FILESYSTEMS": {
        "label": "Mount file systems",
        "severity": "HIGH",
        "description": "Can mount or unmount storage.",
        "attack": [],
    },
    "android.permission.ACCESS_WIFI_STATE": {
        "label": "Wi-Fi state",
        "severity": "LOW",
        "description": "Can read Wi-Fi connection details.",
        "attack": ["T1422.002"],
    },
    "android.permission.ACCESS_NETWORK_STATE": {
        "label": "Network state",
        "severity": "LOW",
        "description": "Can read connectivity state.",
        "attack": ["T1422.001"],
    },
    "android.permission.INTERNET": {
        "label": "Internet",
        "severity": "INFO",
        "description": "Can open network connections. Requested by nearly every app.",
        "attack": [],
    },
    "android.permission.BLUETOOTH_CONNECT": {
        "label": "Bluetooth connect",
        "severity": "LOW",
        "description": "Can interact with paired Bluetooth devices.",
        "attack": [],
    },
    "android.permission.NFC": {
        "label": "NFC",
        "severity": "LOW",
        "description": "Can read and write NFC tags.",
        "attack": [],
    },
    "android.permission.POST_NOTIFICATIONS": {
        "label": "Post notifications",
        "severity": "LOW",
        "description": "Can display notifications.",
        "attack": [],
    },
    "android.permission.WAKE_LOCK": {
        "label": "Wake lock",
        "severity": "LOW",
        "description": "Can keep the CPU awake.",
        "attack": [],
    },
    "android.permission.SCHEDULE_EXACT_ALARM": {
        "label": "Exact alarms",
        "severity": "LOW",
        "description": "Can schedule precise background wake-ups.",
        "attack": [],
    },
}

_SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def permission_detail(name: str) -> dict:
    known = PERMISSIONS.get(name)
    short = (name or "").rsplit(".", 1)[-1] or name
    if known is None:
        return {
            "name": name,
            "short": short,
            "label": short.replace("_", " ").title(),
            "severity": "LOW",
            "description": "Not in the curated catalogue; assess before granting.",
            "attack": [],
            "known": False,
        }
    return {
        "name": name,
        "short": short,
        "label": known["label"],
        "severity": known["severity"],
        "description": known["description"],
        "attack": list(known["attack"]),
        "known": True,
    }


def permission_summary(names: list[str]) -> dict:
    rows = [permission_detail(name) for name in names]
    rows.sort(key=lambda row: (_SEVERITY_RANK.get(row["severity"], 4), row["name"]))
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    for row in rows:
        counts[row["severity"]] = counts.get(row["severity"], 0) + 1
    return {
        "permissions": rows,
        "counts": counts,
        "total": len(rows),
        "dangerous": counts["CRITICAL"] + counts["HIGH"],
        "unknown": sum(1 for row in rows if not row["known"]),
    }


# --------------------------------------------------------------------------- #
# API-signature rules
# --------------------------------------------------------------------------- #
#: ``classes`` match a descriptor prefix (inner classes included).
#: ``methods`` match ``Lclass;->method`` exactly.
#: ``strings`` are exact string-pool matches unless they contain a path
#: separator, in which case they are substring probes over the string corpus.
API_RULES: tuple[dict, ...] = (
    {
        "id": "api.dynamic_code",
        "title": "Loads code at runtime",
        "severity": "HIGH",
        "confidence": 0.88,
        "capability": "dynamic-code-loading",
        "description": "References a DEX/class loader, so executable code can arrive after installation and evade store review.",
        "classes": [
            "Ldalvik/system/DexClassLoader",
            "Ldalvik/system/InMemoryDexClassLoader",
            "Ldalvik/system/BaseDexClassLoader",
            "Ldalvik/system/PathClassLoader",
        ],
        "methods": [
            "Ldalvik/system/DexClassLoader;-><init>",
            "Ldalvik/system/InMemoryDexClassLoader;-><init>",
        ],
        "strings": ["loadDex", "optimizedDirectory", "odex"],
        "attack": ["T1407"],
    },
    {
        "id": "api.command_exec",
        "title": "Executes system commands",
        "severity": "CRITICAL",
        "confidence": 0.9,
        "capability": "command-execution",
        "description": "Can spawn a shell process. Legitimate apps almost never need Runtime.exec on a phone.",
        "classes": ["Ljava/lang/Runtime", "Ljava/lang/ProcessBuilder"],
        "methods": ["Ljava/lang/Runtime;->exec", "Ljava/lang/ProcessBuilder;->start"],
        "strings": ["/system/bin/sh", "/system/xbin/su"],
        "attack": ["T1623.001", "T1605"],
    },
    {
        "id": "api.native_code",
        "title": "Loads native code",
        "severity": "MEDIUM",
        "confidence": 0.6,
        "capability": "native-code",
        "description": "Loads a .so library, moving logic outside the readable DEX.",
        "classes": ["Ljava/lang/System"],
        "methods": ["Ljava/lang/System;->loadLibrary", "Ljava/lang/System;->load"],
        "strings": ["System.loadLibrary"],
        "attack": ["T1575"],
    },
    {
        "id": "api.sms_send",
        "title": "Sends SMS messages",
        "severity": "CRITICAL",
        "confidence": 0.92,
        "capability": "sms-send",
        "description": "References the SMS send APIs. This is the premium-billing and SMS-control primitive.",
        "classes": ["Landroid/telephony/SmsManager"],
        "methods": [
            "Landroid/telephony/SmsManager;->sendTextMessage",
            "Landroid/telephony/SmsManager;->sendMultipartTextMessage",
            "Landroid/telephony/SmsManager;->sendDataMessage",
        ],
        "strings": ["sendTextMessage", "sendMultipartTextMessage"],
        "attack": ["T1582"],
    },
    {
        "id": "api.sms_read",
        "title": "Reads SMS content",
        "severity": "HIGH",
        "confidence": 0.85,
        "capability": "sms-read",
        "description": "Can query the SMS store or parse incoming PDUs - the OTP-interception primitive.",
        "classes": [
            "Landroid/telephony/SmsMessage",
            "Landroid/provider/Telephony$Sms",
            "Landroid/provider/Telephony$Sms$Inbox",
            "Landroid/provider/Telephony$Mms",
        ],
        "methods": ["Landroid/telephony/SmsMessage;->createFromPdu"],
        "strings": ["content://sms", "content://mms", "createFromPdu"],
        "attack": ["T1636.004"],
    },
    {
        "id": "api.contacts",
        "title": "Reads contact data",
        "severity": "HIGH",
        "confidence": 0.8,
        "capability": "contacts",
        "description": "Queries the contacts provider.",
        "classes": ["Landroid/provider/ContactsContract"],
        "methods": ["Landroid/provider/ContactsContract$CommonDataKinds$Phone;->CONTENT_URI"],
        "strings": ["content://com.android.contacts", "ContactsContract"],
        "attack": ["T1636.003"],
    },
    {
        "id": "api.call_log",
        "title": "Reads call history",
        "severity": "HIGH",
        "confidence": 0.8,
        "capability": "call-log",
        "description": "Queries the call-log provider.",
        "classes": ["Landroid/provider/CallLog$Calls"],
        "methods": ["Landroid/provider/CallLog$Calls;->CONTENT_URI"],
        "strings": ["content://call_log", "CallLog$Calls"],
        "attack": ["T1636.002"],
    },
    {
        "id": "api.location",
        "title": "Tracks location",
        "severity": "MEDIUM",
        "confidence": 0.65,
        "capability": "location",
        "description": "Requests location updates or reads the last known position.",
        "classes": [
            "Landroid/location/LocationManager",
            "Lcom/google/android/gms/location/FusedLocationProviderClient",
        ],
        "methods": [
            "Landroid/location/LocationManager;->requestLocationUpdates",
            "Landroid/location/LocationManager;->getLastKnownLocation",
        ],
        "strings": ["requestLocationUpdates", "getLastKnownLocation", "FusedLocationProviderClient"],
        "attack": ["T1430"],
    },
    {
        "id": "api.audio_capture",
        "title": "Records audio",
        "severity": "HIGH",
        "confidence": 0.85,
        "capability": "audio-capture",
        "description": "Starts microphone recording.",
        "classes": ["Landroid/media/MediaRecorder", "Landroid/media/AudioRecord"],
        "methods": [
            "Landroid/media/MediaRecorder;->start",
            "Landroid/media/AudioRecord;->startRecording",
        ],
        "strings": ["startRecording", "MediaRecorder"],
        "attack": ["T1429"],
    },
    {
        "id": "api.camera",
        "title": "Uses the camera",
        "severity": "MEDIUM",
        "confidence": 0.6,
        "capability": "camera",
        "description": "Opens the camera for photo or video capture.",
        "classes": ["Landroid/hardware/Camera", "Landroid/hardware/camera2/CameraManager", "Landroidx/camera"],
        "methods": ["Landroid/hardware/Camera;->open", "Landroid/hardware/camera2/CameraManager;->openCamera"],
        "strings": ["openCamera", "androidx.camera"],
        "attack": ["T1512"],
    },
    {
        "id": "api.screen_capture",
        "title": "Captures the screen",
        "severity": "HIGH",
        "confidence": 0.9,
        "capability": "screen-capture",
        "description": "Uses MediaProjection, which can record everything displayed, including banking apps.",
        "classes": ["Landroid/media/projection/MediaProjection", "Landroid/media/projection/MediaProjectionManager"],
        "methods": ["Landroid/media/projection/MediaProjectionManager;->getMediaProjection"],
        "strings": ["createScreenCaptureIntent", "MediaProjection"],
        "attack": ["T1513"],
    },
    {
        "id": "api.accessibility",
        "title": "Implements an accessibility service",
        "severity": "CRITICAL",
        "confidence": 0.92,
        "capability": "accessibility",
        "description": "Accessibility APIs can read screen text and click for the user across every app.",
        "classes": ["Landroid/accessibilityservice/AccessibilityService", "Landroid/accessibilityservice/AccessibilityNodeInfo"],
        "methods": [
            "Landroid/accessibilityservice/AccessibilityNodeInfo;->performAction",
            "Landroid/accessibilityservice/AccessibilityService;->onAccessibilityEvent",
        ],
        "strings": ["AccessibilityService", "performGlobalAction", "getRootInActiveWindow"],
        "attack": ["T1453", "T1417"],
    },
    {
        "id": "api.overlay",
        "title": "Draws overlays over other apps",
        "severity": "HIGH",
        "confidence": 0.8,
        "capability": "overlay",
        "description": "Creates system-level windows, the primitive behind credential-phishing overlays.",
        "classes": ["Landroid/view/WindowManager$LayoutParams"],
        "methods": ["Landroid/view/WindowManager;->addView"],
        "strings": ["TYPE_APPLICATION_OVERLAY", "TYPE_SYSTEM_ALERT", "SYSTEM_ALERT_WINDOW"],
        "attack": ["T1417.002"],
    },
    {
        "id": "api.keylogging",
        "title": "Implements an input method",
        "severity": "HIGH",
        "confidence": 0.85,
        "capability": "keylogging",
        "description": "A custom keyboard can observe every keystroke, including passwords.",
        "classes": ["Landroid/inputmethodservice/InputMethodService"],
        "methods": ["Landroid/inputmethodservice/InputMethodService;->onKeyDown"],
        "strings": ["InputMethodService", "onKeyDown", "onKeyUp"],
        "attack": ["T1417.001"],
    },
    {
        "id": "api.notification_access",
        "title": "Reads notifications",
        "severity": "HIGH",
        "confidence": 0.9,
        "capability": "notification-access",
        "description": "Implements a notification listener, which exposes message previews and OTP notifications.",
        "classes": ["Landroid/service/notification/NotificationListenerService"],
        "methods": ["Landroid/service/notification/NotificationListenerService;->onNotificationPosted"],
        "strings": ["NotificationListenerService", "onNotificationPosted"],
        "attack": ["T1517"],
    },
    {
        "id": "api.clipboard",
        "title": "Reads the clipboard",
        "severity": "MEDIUM",
        "confidence": 0.7,
        "capability": "clipboard",
        "description": "Reads or writes clipboard content, a common crypto-wallet address-swap trick.",
        "classes": ["Landroid/content/ClipboardManager"],
        "methods": ["Landroid/content/ClipboardManager;->getPrimaryClip", "Landroid/content/ClipboardManager;->setPrimaryClip"],
        "strings": ["getPrimaryClip", "setPrimaryClip"],
        "attack": ["T1414"],
    },
    {
        "id": "api.accounts",
        "title": "Enumerates accounts",
        "severity": "MEDIUM",
        "confidence": 0.7,
        "capability": "accounts",
        "description": "Reads the device account list.",
        "classes": ["Landroid/accounts/AccountManager"],
        "methods": ["Landroid/accounts/AccountManager;->getAccounts", "Landroid/accounts/AccountManager;->getAccountsByType"],
        "strings": ["getAccountsByType", "AccountManager"],
        "attack": ["T1636.005"],
    },
    {
        "id": "api.device_admin",
        "title": "Implements device administration",
        "severity": "HIGH",
        "confidence": 0.85,
        "capability": "device-admin",
        "description": "References the device-admin framework, which can lock or wipe the device.",
        "classes": ["Landroid/app/admin/DeviceAdminReceiver", "Landroid/app/admin/DevicePolicyManager"],
        "methods": ["Landroid/app/admin/DevicePolicyManager;->lockNow", "Landroid/app/admin/DevicePolicyManager;->wipeData"],
        "strings": ["DeviceAdminReceiver", "DevicePolicyManager"],
        "attack": ["T1626.001"],
    },
    {
        "id": "api.package_install",
        "title": "Installs additional packages",
        "severity": "HIGH",
        "confidence": 0.9,
        "capability": "package-install",
        "description": "Uses PackageInstaller or the install intent to add APKs, a dropper primitive.",
        "classes": ["Landroid/content/pm/PackageInstaller"],
        "methods": ["Landroid/content/pm/PackageInstaller;->createSession"],
        "strings": ["application/vnd.android.package-archive", "ACTION_INSTALL_PACKAGE", "PackageInstaller"],
        "attack": ["T1407"],
    },
    {
        "id": "api.package_discovery",
        "title": "Enumerates installed apps",
        "severity": "LOW",
        "confidence": 0.55,
        "capability": "package-discovery",
        "description": "Lists installed packages, often to find a target banking app.",
        "classes": ["Landroid/content/pm/PackageManager"],
        "methods": [
            "Landroid/content/pm/PackageManager;->getInstalledPackages",
            "Landroid/content/pm/PackageManager;->getInstalledApplications",
            "Landroid/content/pm/PackageManager;->queryIntentActivities",
        ],
        "strings": ["getInstalledPackages", "getInstalledApplications"],
        "attack": ["T1418"],
    },
    {
        "id": "api.root_emulator_checks",
        "title": "Checks for root, emulators or instrumentation",
        "severity": "HIGH",
        "confidence": 0.82,
        "capability": "anti-analysis",
        "description": "Looks for root binaries, emulator fingerprints, Frida or Xposed - behaviour whose only purpose is to refuse analysis.",
        "classes": [],
        "methods": [],
        "strings": [
            "/system/app/Superuser.apk",
            "/system/xbin/su",
            "test-keys",
            "ro.build.tags",
            "goldfish",
            "qemu",
            "genymotion",
            "bluestacks",
            "isEmulator",
            "frida",
            "xposed",
            "magisk",
            "busybox",
        ],
        "attack": ["T1633.001", "T1440"],
    },
    {
        "id": "api.anti_debug",
        "title": "Detects a debugger",
        "severity": "HIGH",
        "confidence": 0.8,
        "capability": "anti-analysis",
        "description": "Calls debugger-detection APIs to change behaviour under analysis.",
        "classes": ["Landroid/os/Debug"],
        "methods": ["Landroid/os/Debug;->isDebuggerConnected", "Landroid/os/Debug;->waitForDebugger"],
        "strings": ["isDebuggerConnected", "waitForDebugger"],
        "attack": ["T1633.001"],
    },
    {
        "id": "api.settings_write",
        "title": "Writes secure settings",
        "severity": "CRITICAL",
        "confidence": 0.88,
        "capability": "settings-abuse",
        "description": "Writes Settings.Secure values, a way to grant itself accessibility or notification access.",
        "classes": ["Landroid/provider/Settings$Secure"],
        "methods": ["Landroid/provider/Settings$Secure;->putString", "Landroid/provider/Settings$Secure;->putInt"],
        "strings": ["enabled_accessibility_services", "enabled_notification_listeners"],
        "attack": ["T1453", "T1629"],
    },
    {
        "id": "api.hide_icon",
        "title": "Can hide its launcher icon",
        "severity": "MEDIUM",
        "confidence": 0.75,
        "capability": "icon-hiding",
        "description": "Toggles component enabled state, a way to remove the app icon after first run.",
        "classes": ["Landroid/content/pm/PackageManager"],
        "methods": [
            "Landroid/content/pm/PackageManager;->setComponentEnabledSetting",
            "Landroid/content/pm/PackageManager;->setApplicationEnabledSetting",
        ],
        "strings": ["setComponentEnabledSetting", "COMPONENT_ENABLED_STATE_DISABLED"],
        "attack": ["T1508"],
    },
    {
        "id": "api.anti_uninstall",
        "title": "Blocks uninstallation",
        "severity": "HIGH",
        "confidence": 0.85,
        "capability": "anti-uninstall",
        "description": "Uses device-policy APIs that can prevent removal.",
        "classes": ["Landroid/app/admin/DevicePolicyManager"],
        "methods": [
            "Landroid/app/admin/DevicePolicyManager;->setUninstallBlocked",
            "Landroid/app/admin/DevicePolicyManager;->setPackagesSuspended",
        ],
        "strings": ["setUninstallBlocked", "setPackagesSuspended"],
        "attack": ["T1629.001"],
    },
    {
        "id": "api.foreground",
        "title": "Runs a foreground service",
        "severity": "MEDIUM",
        "confidence": 0.6,
        "capability": "foreground-persistence",
        "description": "Calls startForeground to survive background restrictions.",
        "classes": ["Landroid/app/Service"],
        "methods": ["Landroid/app/Service;->startForeground"],
        "strings": ["startForeground"],
        "attack": ["T1541"],
    },
    {
        "id": "api.webview_bridge",
        "title": "Exposes a JavaScript bridge",
        "severity": "MEDIUM",
        "confidence": 0.7,
        "capability": "webview-bridge",
        "description": "Bridges native code into a WebView, which can be abused when the page is attacker-controlled.",
        "classes": ["Landroid/webkit/WebView"],
        "methods": ["Landroid/webkit/WebView;->addJavascriptInterface", "Landroid/webkit/WebView;->loadUrl"],
        "strings": ["addJavascriptInterface", "loadUrl"],
        "attack": [],
    },
    {
        "id": "api.external_storage",
        "title": "Writes to shared storage",
        "severity": "MEDIUM",
        "confidence": 0.65,
        "capability": "shared-storage",
        "description": "Uses shared-storage paths, where files remain readable by other apps on older Android.",
        "classes": ["Landroid/os/Environment"],
        "methods": ["Landroid/os/Environment;->getExternalStorageDirectory"],
        "strings": ["getExternalStorageDirectory", "getExternalFilesDir"],
        "attack": ["T1533"],
    },
    {
        "id": "api.crypto",
        "title": "Uses cryptography",
        "severity": "LOW",
        "confidence": 0.5,
        "capability": "encryption",
        "description": "References cipher APIs; on its own this is normal, but combined with network code it can hide C2 or exfiltration.",
        "classes": ["Ljavax/crypto/Cipher", "Ljavax/crypto/spec/SecretKeySpec"],
        "methods": ["Ljavax/crypto/Cipher;->getInstance", "Ljavax/crypto/Cipher;->doFinal"],
        "strings": ["AES/GCM", "AES/CBC", "RSA/ECB"],
        "attack": [],
    },
    {
        "id": "api.network",
        "title": "Opens network connections",
        "severity": "INFO",
        "confidence": 0.5,
        "capability": "network",
        "description": "References HTTP/socket APIs. Ubiquitous and not, by itself, suspicious.",
        "classes": [
            "Ljava/net/URL",
            "Ljava/net/HttpURLConnection",
            "Ljava/net/Socket",
            "Lokhttp3/OkHttpClient",
            "Lokhttp3/Request$Builder",
            "Lretrofit2/Retrofit",
        ],
        "methods": ["Ljava/net/URL;->openConnection", "Lokhttp3/OkHttpClient;->newCall"],
        "strings": ["HttpURLConnection", "OkHttpClient", "openConnection"],
        "attack": [],
    },
    {
        "id": "api.ssl_pinning",
        "title": "Pins TLS certificates",
        "severity": "LOW",
        "confidence": 0.55,
        "capability": "ssl-pinning",
        "description": "Pins server certificates, which also resists defensive traffic inspection.",
        "classes": ["Lokhttp3/CertificatePinner"],
        "methods": ["Lokhttp3/CertificatePinner$Builder;->add"],
        "strings": ["CertificatePinner", "sha256/"],
        "attack": ["T1521.003"],
    },
    {
        "id": "api.reflection",
        "title": "Uses Java reflection",
        "severity": "LOW",
        "confidence": 0.45,
        "capability": "reflection",
        "description": "Resolves methods and classes by name at runtime; common in obfuscated code and in SDKs.",
        "classes": ["Ljava/lang/reflect/Method", "Ljava/lang/reflect/Field"],
        "methods": ["Ljava/lang/reflect/Method;->invoke", "Ljava/lang/Class;->forName"],
        "strings": ["java.lang.reflect", "forName", "getDeclaredMethod"],
        "attack": [],
    },
)

#: A capability pair is more diagnostic than either half. These rules only fire
#: when both named capabilities were observed.
COMBINATIONS: tuple[dict, ...] = (
    {
        "id": "combo.banker",
        "title": "Banking-trojan capability profile",
        "severity": "CRITICAL",
        "confidence": 0.85,
        "requires": ["overlay", "accessibility"],
        "description": "Overlay plus accessibility is the standard Android banking-trojan pair: read the screen, then draw a fake login form over the real app.",
        "attack": ["T1417.002", "T1453", "T1635"],
    },
    {
        "id": "combo.otp_theft",
        "title": "SMS/notification interception profile",
        "severity": "CRITICAL",
        "confidence": 0.85,
        "requires": ["sms-read", "notification-access"],
        "description": "Reads both the SMS store and notifications, the two channels one-time passcodes arrive on.",
        "attack": ["T1636.004", "T1517"],
    },
    {
        "id": "combo.dropper",
        "title": "Network-driven dropper profile",
        "severity": "HIGH",
        "confidence": 0.8,
        "requires": ["dynamic-code-loading", "network"],
        "description": "Combines network access with runtime code loading, so a benign-looking installer can fetch its real payload later.",
        "attack": ["T1407", "T1544"],
    },
    {
        "id": "combo.c2_encryption",
        "title": "Encrypted network channel",
        "severity": "MEDIUM",
        "confidence": 0.7,
        "requires": ["encryption", "network"],
        "description": "Uses cryptography alongside network APIs; the pair is consistent with an encrypted C2 or exfiltration channel, but also with ordinary HTTPS.",
        "attack": ["T1521", "T1646"],
    },
    {
        "id": "combo.evasion",
        "title": "Actively resists analysis",
        "severity": "HIGH",
        "confidence": 0.8,
        "requires": ["anti-analysis"],
        "description": "Root, emulator or debugger checks indicate the code behaves differently when a researcher is watching.",
        "attack": ["T1633", "T1440"],
    },
    {
        "id": "combo.sms_control",
        "title": "SMS control kit",
        "severity": "HIGH",
        "confidence": 0.85,
        "requires": ["sms-send", "sms-read"],
        "description": "Can both read and send messages: premium billing, OTP theft or worm propagation.",
        "attack": ["T1582", "T1636.004"],
    },
)

#: Marker strings for commercial Android packers, mapped to their product name.
#: Detection is evidence (a library name), not a guess from entropy alone.
PACKER_MARKERS: tuple[tuple[str, str], ...] = (
    ("libjiagu", "360 Jiagu"),
    ("libjgdtc", "360 Jiagu"),
    ("libshell", "Baidu Protect"),
    ("libbaiduprotect", "Baidu Protect"),
    ("libtup", "Tencent Legu"),
    ("libshella", "Tencent Legu"),
    ("libmobisec", "Alibaba MobiSec"),
    ("libnesec", "NetEase Protect"),
    ("libexec.so", "Bangcle"),
    ("libsecexe", "Bangcle"),
    ("libsecmain", "Bangcle"),
    ("libdexhelper", "Bangcle"),
    ("libapkprotect", "APKProtect"),
    ("libkwscmm", "Kiwi Protect"),
    ("libkwscr", "Kiwi Protect"),
    ("libmetasec", "MetaSec"),
    ("libsnclient", "NetEase Protect"),
    ("classes.dex.dat", "DEX encryption stub"),
    ("assets/jiagu", "360 Jiagu"),
    ("com/qihoo/util", "360 Jiagu"),
    ("com/tencent/stubs", "Tencent Legu"),
    ("com/baidu/protect", "Baidu Protect"),
    ("com/secneo/apkwrapper", "SecNeo"),
    ("com/net/idle", "NetEase Protect"),
    ("com/ali/mobisecenhance", "Alibaba MobiSec"),
    ("com/stub/stubapp", "APKProtect"),
)


def _rule_match(rule: dict, classes: set[str], methods: set[str], strings: set[str], text: str) -> list[str]:
    hits: list[str] = []
    for needle in rule.get("classes") or []:
        base = needle.rstrip(";")
        for cls in classes:
            if cls == needle or cls.startswith(base + "$"):
                hits.append(cls)
                break
    for needle in rule.get("methods") or []:
        if needle in methods:
            hits.append(needle)
    for needle in rule.get("strings") or []:
        if needle in strings:
            hits.append(needle)
        elif len(needle) >= 6 and needle in text:
            hits.append(needle)
    # Stable de-duplication, capped for the report.
    return list(dict.fromkeys(hits))[:4]


def _build_corpus(dex_reports: list[dict], string_budget: int = 250_000) -> tuple[set[str], set[str], set[str], str]:
    classes: set[str] = set()
    methods: set[str] = set()
    strings: set[str] = set()
    corpus: list[str] = []
    for report in dex_reports:
        for row in report.get("classes") or []:
            name = row.get("name") or ""
            if name:
                classes.add(name)
        for ref in report.get("_method_refs") or []:
            methods.add(ref)
            classes.add(ref.split("->", 1)[0])
        for value in report.get("_strings") or []:
            if not value or len(value) > 512:
                continue
            strings.add(value)
            if len(corpus) < string_budget:
                corpus.append(value)
    return classes, methods, strings, "\n".join(corpus)


def analyze_dex_capabilities(dex_reports: list[dict], findings: list[dict]) -> dict:
    """Match API rules against the DEX corpus and return observed capabilities."""
    classes, methods, strings, text = _build_corpus(dex_reports)
    hits: list[dict] = []
    capabilities: set[str] = set()

    for rule in API_RULES:
        evidence = _rule_match(rule, classes, methods, strings, text)
        if not evidence:
            continue
        capabilities.add(rule["capability"])
        hits.append(
            {
                "id": rule["id"],
                "title": rule["title"],
                "severity": rule["severity"],
                "description": rule["description"],
                "evidence": evidence,
                "attack": list(rule.get("attack") or []),
                "confidence": rule["confidence"],
            }
        )
        add_finding(
            findings,
            fid=rule["id"],
            title=rule["title"],
            severity=rule["severity"],
            description=rule["description"],
            evidence=evidence,
            confidence=rule["confidence"],
            category="capability",
            attack=rule.get("attack") or (),
            capability=rule["capability"],
        )

    combos: list[dict] = []
    for combo in COMBINATIONS:
        required = set(combo["requires"])
        if not required.issubset(capabilities):
            continue
        combos.append(
            {
                "id": combo["id"],
                "title": combo["title"],
                "severity": combo["severity"],
                "description": combo["description"],
                "attack": list(combo.get("attack") or []),
            }
        )
        add_finding(
            findings,
            fid=combo["id"],
            title=combo["title"],
            severity=combo["severity"],
            description=combo["description"],
            evidence=[f"observed: {', '.join(sorted(required))}"],
            confidence=combo["confidence"],
            category="capability",
            attack=combo.get("attack") or (),
            capability=combo["id"].split(".", 1)[-1],
        )

    return {
        "capabilities": sorted(capabilities),
        "api_hits": sorted(hits, key=lambda row: _SEVERITY_RANK.get(row["severity"], 4)),
        "combinations": combos,
        "corpus": {
            "classes": len(classes),
            "methods": len(methods),
            "strings": len(strings),
        },
    }


def detect_packers(members: list[str], class_names: set[str]) -> list[dict]:
    """Detect named packer/protector artefacts from member and class names."""
    lowered = [m.lower() for m in members]
    joined = "\n".join(lowered)
    lower_classes = [c.lower() for c in class_names]
    class_blob = "\n".join(lower_classes)
    out: list[dict] = []
    seen: set[str] = set()
    for marker, product in PACKER_MARKERS:
        if product in seen:
            continue
        probe = marker.lower()
        evidence: list[str] = []
        if probe in joined:
            evidence.append(probe)
        if probe in class_blob:
            # Find the readable hit rather than printing a lower-cased blob.
            for cls in class_names:
                if probe in cls.lower():
                    evidence.append(cls)
                    break
        if evidence:
            seen.add(product)
            out.append({"product": product, "evidence": evidence[:3], "marker": marker})
    return out


# --------------------------------------------------------------------------- #
# Manifest interpretation
# --------------------------------------------------------------------------- #
_COMPONENT_LABEL = {
    "activity": "activity",
    "activity-alias": "activity alias",
    "service": "service",
    "receiver": "broadcast receiver",
    "provider": "content provider",
}


def _has_launcher(manifest: dict) -> bool:
    for component in manifest.get("components") or []:
        for intent_filter in component.get("intent_filters") or []:
            if (
                "android.intent.action.MAIN" in (intent_filter.get("actions") or [])
                and "android.intent.category.LAUNCHER" in (intent_filter.get("categories") or [])
            ):
                return True
    return False


def _is_effectively_exported(component: dict) -> bool:
    if component.get("exported") is not None:
        return bool(component.get("exported"))
    # Before Android 12, an intent filter implicitly exported the component.
    return bool(component.get("intent_filters"))


def _is_launcher_component(component: dict) -> bool:
    for intent_filter in component.get("intent_filters") or []:
        actions = intent_filter.get("actions") or []
        categories = intent_filter.get("categories") or []
        if "android.intent.action.MAIN" in actions and "android.intent.category.LAUNCHER" in categories:
            return True
    return False


def analyze_manifest(manifest: dict, findings: list[dict]) -> dict:
    """Turn the parsed manifest into permissions, exposure and posture findings."""
    permissions = list(manifest.get("permissions") or [])
    summary = permission_summary(permissions)
    app = manifest.get("application") or {}
    sdk = manifest.get("uses_sdk") or {}
    components = manifest.get("components") or []

    exported: list[dict] = []
    exported_unprotected: list[dict] = []
    for component in components:
        if not _is_effectively_exported(component):
            continue
        row = {
            "type": component.get("type"),
            "name": component.get("name"),
            "permission": component.get("permission") or "",
            "authorities": component.get("authorities") or "",
            "launcher": _is_launcher_component(component),
            "actions": sorted(
                {
                    action
                    for intent_filter in component.get("intent_filters") or []
                    for action in intent_filter.get("actions") or []
                }
            ),
        }
        exported.append(row)
        if row["permission"]:
            continue
        if row["type"] == "activity" and row["launcher"]:
            # The launcher activity must be exported; this is not exposure.
            continue
        exported_unprotected.append(row)

    if exported_unprotected:
        groups: dict[str, list[str]] = {}
        for row in exported_unprotected:
            groups.setdefault(row["type"] or "component", []).append(row["name"] or "?")
        for kind, names in groups.items():
            provider = kind == "provider"
            add_finding(
                findings,
                fid=f"manifest.exported.{kind}",
                title=f"Exported {_COMPONENT_LABEL.get(kind, kind)} without permission",
                severity="CRITICAL" if provider else "HIGH",
                description=(
                    "A content provider reachable by any app can expose stored data or files."
                    if provider
                    else "Any installed app can invoke this component directly, bypassing the launcher and any UI checks."
                ),
                evidence=[f"{kind}: {name}" for name in names[:6]],
                confidence=0.85 if provider else 0.75,
                category="structure",
                attack=["T1626"] if provider else [],
            )

    providers = [c for c in components if c.get("type") == "provider"]
    for provider in providers:
        exported_flag = _is_effectively_exported(provider)
        if exported_flag and (provider.get("grantUriPermissions") or provider.get("authorities")):
            add_finding(
                findings,
                fid="manifest.provider_uri_grant",
                title="Exported content provider grants URI access",
                severity="HIGH",
                description="grantUriPermissions with an exported provider lets other apps read content the provider serves.",
                evidence=[provider.get("name") or "", provider.get("authorities") or ""],
                confidence=0.8,
                category="structure",
                attack=[],
            )
            break

    if bool(app.get("debuggable")):
        add_finding(
            findings,
            fid="manifest.debuggable",
            title="Application is debuggable",
            severity="HIGH",
            description="A debuggable release build lets anyone attach a debugger or use run-as to read private data.",
            evidence=["android:debuggable=\"true\""],
            confidence=0.9,
            category="structure",
            attack=["T1626"],
        )

    if app.get("allow_backup") is True:
        add_finding(
            findings,
            fid="manifest.allow_backup",
            title="Application data can be backed up",
            severity="MEDIUM",
            description="adb backup can extract the app's private data on devices that still honour it.",
            evidence=["android:allowBackup=\"true\""],
            confidence=0.8,
            category="structure",
            attack=["T1409"],
        )

    if app.get("test_only") is True:
        add_finding(
            findings,
            fid="manifest.test_only",
            title="Application is marked test-only",
            severity="MEDIUM",
            description="testOnly builds are not meant for distribution and are used to bypass some install checks.",
            evidence=["android:testOnly=\"true\""],
            confidence=0.8,
            category="structure",
            attack=[],
        )

    if app.get("uses_cleartext_traffic") is True:
        add_finding(
            findings,
            fid="manifest.cleartext_traffic",
            title="Cleartext HTTP is permitted",
            severity="MEDIUM",
            description="Network traffic may travel unencrypted, exposing credentials and C2 content to interception.",
            evidence=["android:usesCleartextTraffic=\"true\""],
            confidence=0.85,
            category="structure",
            attack=[],
        )

    if app.get("request_legacy_external_storage") is True:
        add_finding(
            findings,
            fid="manifest.legacy_storage",
            title="Requests legacy external storage",
            severity="LOW",
            description="Opts out of scoped storage, broadening file access on older targets.",
            evidence=["android:requestLegacyExternalStorage=\"true\""],
            confidence=0.75,
            category="structure",
            attack=[],
        )

    if not _has_launcher(manifest) and components:
        add_finding(
            findings,
            fid="manifest.no_launcher",
            title="No launcher icon is declared",
            severity="HIGH",
            description="Without a MAIN/LAUNCHER activity the app has no visible icon, a common way to hide after installation.",
            evidence=["no MAIN/LAUNCHER intent filter"],
            confidence=0.85,
            category="structure",
            attack=["T1508"],
        )

    try:
        min_sdk = int(sdk.get("min_sdk")) if sdk.get("min_sdk") is not None else None
    except (TypeError, ValueError):
        min_sdk = None
    if min_sdk is not None and min_sdk < 24:
        add_finding(
            findings,
            fid="manifest.old_min_sdk",
            title="Supports Android versions below 7.0",
            severity="LOW" if min_sdk >= 21 else "MEDIUM",
            description="Old minimum SDK levels miss modern sandboxing, TLS defaults and permission controls.",
            evidence=[f"minSdkVersion={min_sdk}"],
            confidence=0.9,
            category="structure",
            attack=[],
        )

    # Persistence components with recognizable system actions.
    boot_receivers = [
        c
        for c in components
        if c.get("type") == "receiver"
        and any(
            "android.intent.action.BOOT_COMPLETED" in (f.get("actions") or [])
            for f in c.get("intent_filters") or []
        )
    ]
    if boot_receivers:
        add_finding(
            findings,
            fid="manifest.boot_receiver",
            title="Restarts at device boot",
            severity="MEDIUM",
            description="A boot receiver relaunches the app after reboot without user interaction.",
            evidence=[c.get("name") or "" for c in boot_receivers[:4]],
            confidence=0.85,
            category="capability",
            attack=["T1624.001"],
        )

    accessibility_services = [
        c
        for c in components
        if c.get("type") == "service"
        and (
            "BIND_ACCESSIBILITY_SERVICE" in (c.get("permission") or "")
            or any("accessibilityservice" in (m.get("name") or "") for m in c.get("meta_data") or [])
        )
    ]
    if accessibility_services:
        add_finding(
            findings,
            fid="manifest.accessibility_service",
            title="Declares an accessibility service",
            severity="CRITICAL",
            description="The service can observe every app's screen and perform actions once the user enables it.",
            evidence=[c.get("name") or "" for c in accessibility_services[:4]],
            confidence=0.9,
            category="capability",
            attack=["T1453", "T1417"],
        )

    notification_listeners = [
        c
        for c in components
        if c.get("type") == "service"
        and "BIND_NOTIFICATION_LISTENER_SERVICE" in (c.get("permission") or "")
    ]
    if notification_listeners:
        add_finding(
            findings,
            fid="manifest.notification_listener",
            title="Declares a notification listener",
            severity="HIGH",
            description="The service can read every notification, including OTP and message previews.",
            evidence=[c.get("name") or "" for c in notification_listeners[:4]],
            confidence=0.9,
            category="capability",
            attack=["T1517"],
        )

    device_admins = [
        c
        for c in components
        if c.get("type") == "receiver"
        and (
            "BIND_DEVICE_ADMIN" in (c.get("permission") or "")
            or any("device_admin" in (m.get("name") or "") for m in c.get("meta_data") or [])
        )
    ]
    if device_admins:
        add_finding(
            findings,
            fid="manifest.device_admin",
            title="Declares a device administrator",
            severity="HIGH",
            description="Device-admin rights can lock or wipe the phone and resist uninstallation.",
            evidence=[c.get("name") or "" for c in device_admins[:4]],
            confidence=0.9,
            category="capability",
            attack=["T1626.001"],
        )

    # Permission-only evidence is deliberately weak: apps over-request.
    severe = [
        row for row in summary["permissions"] if row["severity"] in ("CRITICAL", "HIGH")
    ]
    if severe:
        add_finding(
            findings,
            fid="manifest.sensitive_permissions",
            title="Requests sensitive permissions",
            severity="HIGH" if len(severe) >= 5 else "MEDIUM",
            description="Each permission is a capability the app may exercise; permission count alone is not proof of intent.",
            evidence=[f"{row['short']}: {row['label']}" for row in severe[:10]],
            confidence=0.55,
            category="permission",
            attack=sorted({tid for row in severe for tid in row.get("attack") or []}),
        )

    high_count = summary["counts"]["HIGH"] + summary["counts"]["CRITICAL"]
    if high_count >= 8:
        add_finding(
            findings,
            fid="manifest.permission_overreach",
            title="Requests an unusually broad permission set",
            severity="MEDIUM",
            description="Eight or more high-impact permissions is well above a typical app's needs.",
            evidence=[f"{high_count} high-impact permissions requested"],
            confidence=0.7,
            category="permission",
            attack=[],
        )

    return {
        "package": manifest.get("package") or "",
        "version_name": manifest.get("version_name") or "",
        "version_code": manifest.get("version_code"),
        "min_sdk": sdk.get("min_sdk"),
        "target_sdk": sdk.get("target_sdk"),
        "max_sdk": sdk.get("max_sdk"),
        "compile_sdk": manifest.get("compile_sdk"),
        "install_location": manifest.get("install_location") or "",
        "application": {
            "label": app.get("label") or "",
            "debuggable": app.get("debuggable"),
            "allow_backup": app.get("allow_backup"),
            "uses_cleartext_traffic": app.get("uses_cleartext_traffic"),
            "network_security_config": app.get("network_security_config") or "",
            "test_only": app.get("test_only"),
            "app_component_factory": app.get("app_component_factory") or "",
        },
        "launcher": _has_launcher(manifest),
        "permissions": summary,
        "components": {
            "total": len(components),
            "exported": exported[:80],
            "exported_unprotected": exported_unprotected[:80],
            "activities": sum(1 for c in components if c.get("type") in ("activity", "activity-alias")),
            "services": sum(1 for c in components if c.get("type") == "service"),
            "receivers": sum(1 for c in components if c.get("type") == "receiver"),
            "providers": sum(1 for c in components if c.get("type") == "provider"),
        },
        "uses_features": (manifest.get("uses_features") or [])[:40],
        "queries": manifest.get("queries") or {"packages": [], "intents": []},
        "declared_permissions": (manifest.get("declared_permissions") or [])[:20],
        "attributes": manifest.get("attributes") or {},
    }
