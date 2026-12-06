# Sandbox host requirements (Windows + VirtualBox)

The detonation engine is only as reliable as the host it runs on. Two host-level
conditions will make every run fail **while looking like a software bug**, and
both are easy to get wrong on a fresh machine. This page covers them, plus how to
verify the host is actually ready.

---

## 1. Antivirus must not eat the sample (the big one)

**Symptom**

```
sample never reached the VM — transfer of <sha256>.exe failed:
scp: open local "...\artifacts\<sha256>.exe": Permission denied
```

or the artifact simply vanishes from the run directory mid-run.

**Cause**

Windows Defender's real-time protection scans the run directory as soon as the
archive is unpacked, recognises the malware, and quarantines it — usually within
a second. Every later attempt to *open* that file (by `scp`, or by anything else)
fails with `Permission denied` or `No such file or directory`, so it looks like a
transfer problem. It is not.

Confirm it in Defender's own log:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-Windows Defender/Operational'; ID=1116,1117
} -MaxEvents 10 |
  Select-Object TimeCreated, @{n='Msg';e={$_.Message -split "`n" | Select-Object -First 12}}
```

A detection naming your run directory (`...\artifacts\<sha>.exe`) confirms it.

**Note:** the base64 transfer fallback does **not** help. Defender inspects the
decoded contents of base64 containers, so it removes that copy too — the
detection is reported as `containerfile:...exe.b64->(Base64)`. Do not rely on
encoding to move malware past the host AV.

**Fix — two layers, either of which is sufficient**

*Layer 1: the platform already avoids the problem.* `archive.extract()` keeps the
unpacked bytes in memory (`Unit.data`), and when the on-disk copy is gone the
driver streams them straight into the guest over SSH stdin (`_push_bytes`) — so
there is nothing for the scanner to have removed. Base64 is deliberately *not*
used for this: Defender decodes and scans base64 containers too.

The transfer is ordered **scp first, stream as fallback**. `scp` is much faster,
so a host with correct exclusions never pays the streaming cost.

> **Streaming is slow — roughly 3 KB/s** on a 2 GB guest, because the guest-side
> read loop is the bottleneck. That is fine for typical malware (a 100 KB sample
> takes about 30 s) but a 5 MB sample would take ~25 minutes. If you routinely
> detonate large samples, add the AV exclusions below so `scp` stays on the fast
> path. The timeout scales with payload size and the result is always verified by
> byte count, so a slow transfer degrades rather than silently truncating.

*Layer 2: exclude the working directories.* This keeps the on-disk copy of the
sample intact, which is the audit trail, keeps transfers on the fast `scp` path,
and stops a Defender detection firing on every single run:

```powershell
# Elevated PowerShell
.\infrastructure\sandbox\harden-host.ps1
```

The script adds `storage\` and `data\` to the Defender exclusion list and
verifies the result. Check the current state without changing anything:

```powershell
.\infrastructure\sandbox\harden-host.ps1 -Check
```

If **Tamper Protection** is on, Defender may refuse programmatic changes. The
script says so explicitly and prints the manual path:

> Windows Security → Virus & threat protection → Manage settings → Exclusions →
> Add or remove exclusions

> **Security note.** Excluding a directory from antivirus is a real decision.
> Do it only on a dedicated analysis host. Never apply these exclusions on a
> machine you browse the web or read email from.

Using a third-party AV? Add the same two directories to *its* exclusion list —
the script prints the paths it would have used.

**Tuning the in-memory path**

```ini
# .env — bytes retained in memory for streaming transfers (default 64 MB).
# Malware is small, so this covers essentially every real sample.
SANDBOX_ARCHIVE_INMEMORY_MAX_MB=64
```

Set it to `0` to always transfer from disk. Above the cap the artifact falls back
to the on-disk path automatically, so a large container degrades instead of
failing.

---

## 2. The guest needs enough RAM

**Symptom**

The run gets further — the sample executes and screenshots appear — then dies
late:

```
the in-guest agent produced no telemetry (could not retrieve C:\smahg\events.json
after 8 attempts): ssh: connect to host 127.0.0.1 port 2222: Connection refused
```

In the captured frames you can see the tell: a browser reporting *"closed
unexpectedly"*, or the desktop re-appearing mid-run. **The guest rebooted.**

**Cause**

A Windows 10 guest with only 2 GB cannot hold Defender, a browser, the in-guest
agent and the sample at once. It starts swapping, applications are killed, and
the guest can restart — taking `sshd` with it and losing the run at the finish
line.

**Fix**

Give the detonation VM **4 GB or more** (and 2+ vCPUs):

```ini
# .env
SANDBOX_VM_MEMORY_MB=4096
SANDBOX_VM_CPUS=2
```

The driver applies these to every clone *after* restoring the snapshot (a
snapshot captures the machine config, so changes made earlier are rewound). It
never lowers what the base VM already has, and it refuses to raise the value when
the host cannot spare the memory — over-committing the host is worse, because the
VM either refuses to start or thrashes. When it skips the raise it logs why:

```
sandbox VM smahg-win_<run> has only 2048 MB RAM and the host has 2103 MB free;
keeping 2048 MB. A Windows 10 guest under ~4 GB can reboot or drop SSH mid-run
and lose its telemetry.
```

The host needs roughly **VM RAM + 2 GB** free to run a detonation comfortably.

Telemetry retrieval is retried 8 times with a widening gap, so a guest that
bounces `sshd` and comes back still yields its evidence — the file is on the
clone's disk the whole time. A guest that reboots *repeatedly* will still fail,
which is the signal to add RAM rather than retries.

### The host must actually be able to back the guest

**Symptom**

Every run dies at the very start, before anything executes:

```
TimeoutError: Windows guest SSH did not come up in time
```

No screenshots, but the run directory holds a large `capture.pcap` and a
multi-GB `memory.dmp` — the guest *was* running. This looks like an SSH, NAT or
snapshot problem, and it is none of them.

**Cause**

VirtualBox will happily start a 4 GB guest on a host with 1 GB free. The guest
then swaps itself into a crawl and `sshd` never answers inside
`SANDBOX_VM_BOOT_WAIT_SECONDS` (420s), so the run burns the entire boot budget to
report a misleading SSH error. Measured on this project's 8 GB dev host, the
baseline is ~1 GB free with browsers + Nessus + Defender resident —
against a 4096 MB guest.

**Fix**

Free the RAM (close browsers, Nessus, spare editors) before queueing a
detonation, or move the sandbox to a host with room. The driver now checks this
itself and refuses to boot rather than waste the timeout:

```
insufficient host RAM: only 1079 MB of host RAM is free (of 7710 MB) but
smahg-win-SBX-2026-000058 is configured for 4096 MB. Close memory-hungry
applications and retry — a starved guest boots too slowly for sshd to answer,
and the run fails after the full boot timeout.
```

The check runs *after* the clone is configured (so it sees the RAM the clone will
really use) and *before* boot, turning a 7-minute dead end into ~11 seconds. It
treats free host RAM below `SANDBOX_HOST_MEMORY_MIN_FREE_RATIO` (default `0.5`) of
the guest's RAM as fatal, and merely warns in between — VirtualBox overcommits,
and a tight host often still works.

`GET /api/v1/sandbox/status` reports the same numbers up front, so the console can
warn *before* a run is queued:

```json
"host_memory": { "free_mb": 1206, "total_mb": 7710, "guest_mb": 4096, "sufficient": false }
```

---

## 3. The guest must not destroy the sample either

**Symptom**

The run completes and produces a verdict, but the artifact shows:

```
process_attempt: This command cannot be run due to the error:
                 The system cannot find the file specified.
```

and a `sample_staged` event with `exists=False` — the sample was transferred
(and its size verified) but is gone by the time the agent tries to launch it.

**Cause**

A stock Windows 10 guest re-enables **Windows Defender** as soon as Windows
Update's servicing stack gets going. The process list during such a run shows
`TrustedInstaller.exe`, `TiWorker` and `MusNotificationUx.exe`. Defender then
quarantines the sample out of `C:\smahg` between the transfer and the launch, so
nothing executes and the report looks like a benign file.

**Fix — automatic.** The driver hardens the guest over SSH before every
detonation (`_harden_guest`) and emits a `guest_hardened` event:

* stops and disables `wuauserv`, `UsoSvc`, `WaaSMedicSvc`, `DoSvc`, `BITS`
* sets Defender policy keys under
  `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` (including the
  `Real-Time Protection` subkey)

> The hardening deliberately uses **no Defender cmdlets**. Calling
> `Set-MpPreference` *starts* the Defender service when it is stopped — observed
> live: real-time protection went `False` → `True` after such a call. So
> "disabling" protection that way can switch it on. Registry policy and service
> control have no such side effect.

**Bonus effect.** Disabling Windows Update removes a large amount of baseline
noise. In one measured run **every** DNS event the agent captured pointed at
Microsoft update/telemetry hosts (`*.dsp.mp.microsoft.com`,
`fe2cr.update.microsoft.com`, `login.live.com`, …), which completely buried the
sample's own network behaviour. Expect noticeably cleaner telemetry with this in
place.

For a permanently hardened image, apply the same settings when provisioning and
take the `smahg-clean` snapshot afterwards, so even a cold clone starts clean.

---

## 4. Verify the host before trusting a run

```powershell
# 1. Are the exclusions in place?
.\infrastructure\sandbox\harden-host.ps1 -Check

# 2. Does the backend see a usable VM?
.venv\Scripts\python.exe scripts\check_sandbox.py

# 3. Is host AV going to interfere? (also surfaced by GET /api/sandbox/status)
.venv\Scripts\python.exe -c "import sys;sys.path.insert(0,'backend');from app.services.sandbox.windows_driver import defender_status;print(defender_status())"
```

`GET /api/sandbox/status` now includes a `host_av` block:

```json
"host_av": {
  "platform": "nt",
  "available": true,
  "realtime_protection": true,
  "tamper_protection": true,
  "running_mode": "Normal",
  "warning": "Host antivirus real-time protection is ON. Unless the sandbox directories ... every detonation will fail. Run infrastructure\\sandbox\\harden-host.ps1 as Administrator."
}
```

A non-empty `warning` means a detonation on this host is likely to fail for a
reason that has nothing to do with the platform.

### Isolating a failure: the benign smoke test

To prove the pipeline itself is healthy independently of host AV, detonate a
harmless artifact through the identical path:

```bash
.venv/Scripts/python.exe _smoke_probe.py
```

It drives the real driver end to end (clone → boot → deploy agent → push →
execute → collect → video/screenshots → teardown) with a benign `.cmd` that opens
Notepad. If that produces telemetry and frames, the sandbox is fine and the
remaining problem is host AV or guest RAM. If it fails, the problem is in the
platform.

---

## Checklist for a new detonation host

| Requirement | Why |
| --- | --- |
| Windows 10/11 + VirtualBox 7.x | Backend for the `vbox-win10` driver |
| ≥ 4 GB RAM for the VM, **and that much again free on the host** | Under ~4 GB the guest reboots and loses telemetry; if the host cannot back the guest's RAM it never boots sshd in time |
| 2+ vCPUs for the VM | 1 vCPU makes the guest baseline scan time out |
| Base VM `smahg-win10-base` with the `smahg-clean` snapshot | The clone source; verified by `check_sandbox.py` |
| SSH key at `data/sandbox/keys/smahg-sandbox` | Key auth into the guest |
| Port 2222 free on the host | NAT port-forward for guest SSH |
| **No** other VirtualBox VM running | A competing `ssh` NAT rule steals the port |
| `storage\` and `data\` excluded from AV *(recommended)* | Samples now stream from memory, so this is not required — but it preserves the on-disk audit trail and stops a detection firing on every run |
