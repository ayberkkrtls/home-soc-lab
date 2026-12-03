"""Benign baseline activity, including look-alikes that a sloppy rule would alert on.

The look-alikes are the interesting part: every detection must stay silent on them.
"""
from __future__ import annotations

import random
from datetime import datetime, timedelta

from lab import events as ev

HOSTS = ["WS01", "WS02", "WS03", "FS01"]
USERS = ["j.smith", "a.yilmaz", "m.kaya", "e.demir"]
EXPLORER = "C:\\Windows\\explorer.exe"
SERVICES = "C:\\Windows\\System32\\services.exe"
PS = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
CMD = "C:\\Windows\\System32\\cmd.exe"

ROUTINE = [
    ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe --profile-directory=Default", EXPLORER),
    ("C:\\Users\\{u}\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe", "Teams.exe --system-initiated", EXPLORER),
    ("C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "OUTLOOK.EXE /recycle", EXPLORER),
    ("C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", '"EXCEL.EXE" "\\\\FS01\\Finance\\budget_2026.xlsx"', EXPLORER),
    ("C:\\Windows\\System32\\svchost.exe", "svchost.exe -k netsvcs -p -s Schedule", SERVICES),
    ("C:\\Windows\\System32\\notepad.exe", "notepad.exe C:\\Users\\{u}\\Desktop\\todo.txt", EXPLORER),
    ("C:\\Windows\\System32\\cmd.exe", "cmd.exe", EXPLORER),
    ("C:\\Windows\\System32\\SearchIndexer.exe", "SearchIndexer.exe /Embedding", SERVICES),
]

# (image, command line, parent, original file name, description) - benign but close to a detection
LOOKALIKES = [
    (PS, "powershell.exe -ExecutionPolicy Bypass -File C:\\Scripts\\inventory.ps1", CMD, "PowerShell.EXE", None),
    (PS, "powershell.exe Get-MpPreference | Select-Object DisableRealtimeMonitoring", CMD, "PowerShell.EXE", None),
    (PS, "powershell.exe Update-MpSignature", SERVICES, "PowerShell.EXE", None),
    ("C:\\Windows\\System32\\schtasks.exe", "schtasks /query /fo LIST /v", CMD, "schtasks.exe", None),
    ("C:\\Windows\\System32\\schtasks.exe", 'schtasks /create /tn "Adobe Acrobat Update" /tr "C:\\Program Files\\Adobe\\ARM\\1.0\\AdobeARM.exe" /sc daily', "C:\\Windows\\System32\\msiexec.exe", "schtasks.exe", None),
    ("C:\\Windows\\System32\\net.exe", "net use Z: \\\\FS01\\Projects", EXPLORER, "net.exe", None),
    ("C:\\Windows\\System32\\net.exe", "net localgroup administrators", CMD, "net.exe", None),
    ("C:\\Windows\\System32\\vssadmin.exe", "vssadmin list shadows", CMD, "VSSADMIN.EXE", None),
    ("C:\\Windows\\System32\\certutil.exe", "certutil -decode C:\\Temp\\cert.b64 C:\\Temp\\cert.cer", CMD, "CertUtil.exe", None),
    ("C:\\Windows\\System32\\certutil.exe", "certutil -store my", CMD, "CertUtil.exe", None),
    ("C:\\Tools\\rclone.exe", "rclone.exe version", CMD, "rclone.exe", "Rsync for cloud storage"),
    ("C:\\Windows\\System32\\bcdedit.exe", "bcdedit /enum", CMD, "bcdedit.exe", None),
    ("C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "chrome.exe https://intranet.corp.local", "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE", "chrome.exe", None),
]


def baseline_events(start: datetime, minutes: int = 120, seed: int = 1337) -> list[dict]:
    rnd = random.Random(seed)
    out: list[dict] = []

    def at() -> datetime:
        return start + timedelta(seconds=rnd.randint(-1800, minutes * 60))

    for _ in range(260):
        image, cmd, parent = rnd.choice(ROUTINE)
        user = rnd.choice(USERS)
        out.append(ev.process_start(at(), rnd.choice(HOSTS), user, image.format(u=user), cmd.format(u=user), parent))
    for image, cmd, parent, orig, desc in LOOKALIKES:
        for _ in range(3):
            out.append(ev.process_start(at(), rnd.choice(HOSTS), rnd.choice(USERS), image, cmd, parent,
                                        original_name=orig, description=desc))
    for host in HOSTS:  # Defender and EDR touching LSASS legitimately
        out.append(ev.process_access(at(), host, "C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.24090-11\\MsMpEng.exe",
                                     "C:\\Windows\\system32\\lsass.exe", "0x1410"))
        out.append(ev.process_access(at(), host, "C:\\Windows\\System32\\svchost.exe", "C:\\Windows\\system32\\lsass.exe", "0x1000"))
    for _ in range(60):  # normal Kerberos: AES tickets, and RC4 for machine accounts / krbtgt
        out.append(ev.kerberos_service_ticket(at(), "DC01", rnd.choice(USERS), rnd.choice(["svc_mssql", "HTTP/intranet", "cifs/FS01"]),
                                              "0x12", f"10.10.20.{rnd.randint(10, 90)}"))
    for _ in range(10):
        out.append(ev.kerberos_service_ticket(at(), "DC01", "WS02$", "WS02$", "0x17", "10.10.20.42"))
        out.append(ev.kerberos_service_ticket(at(), "DC01", "WS03$", "krbtgt", "0x17", "10.10.20.43"))
    out.append(ev.local_group_member_added(at(), "WS02", "helpdesk", "CN=a.yilmaz,CN=Users,DC=corp,DC=local",
                                           "Remote Desktop Users", "S-1-5-32-555"))
    out.append(ev.service_installed(at(), "WS03", "IntcAudioBus", "C:\\Windows\\System32\\drivers\\IntcAudioBus.sys"))
    out.append(ev.service_installed(at(), "FS01", "Veeam Agent", "\"C:\\Program Files\\Veeam\\Endpoint Backup\\Veeam.EndPoint.Service.exe\""))
    out.append(ev.eventlog_service_event(at(), "WS02", 1100))
    return out
