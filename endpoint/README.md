# Connect a real Windows VM

The simulator is enough to practise detection and triage. To see the same detections fire on
**real** telemetry, add a disposable Windows VM and replay the techniques with Atomic Red Team.

> ⚠️ Use an isolated VM on a host-only network, snapshot it first, and never run Atomic tests on a production or personal machine.

## 1. Network

Give the VM a host-only adapter. In `.env`, set `ES_BIND` to the host's IP on that adapter
(for example `192.168.56.1`), then run `make up` again.

## 2. Audit policy (elevated cmd)

```bat
auditpol /set /subcategory:"Process Creation" /success:enable
auditpol /set /subcategory:"Kerberos Service Ticket Operations" /success:enable /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable
auditpol /set /subcategory:"Security System Extension" /success:enable
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f
```

Kerberoasting (4769) is logged on the **domain controller**, so a DC VM is needed to test that step.

## 3. Sysmon

Install [Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) with a community configuration such as
[sysmon-modular](https://github.com/olafhartong/sysmon-modular). It must log Event ID 1 (process creation) and Event ID 10 (process access to `lsass.exe`).

```bat
sysmon64.exe -accepteula -i sysmonconfig.xml
```

## 4. Winlogbeat

Install [Winlogbeat](https://www.elastic.co/downloads/beats/winlogbeat) **8.17** and replace its config with [`winlogbeat.yml`](winlogbeat.yml),
changing `hosts` to your lab host. Then:

```powershell
.\winlogbeat.exe test config -c .\winlogbeat.yml -e
.\winlogbeat.exe test output -c .\winlogbeat.yml -e
Start-Service winlogbeat
```

Events land in `soc-lab-endpoints-*`. They are covered by the lab's index template, so the same case-insensitive matching applies.

## 5. Replay the intrusion with Atomic Red Team

Install [Invoke-AtomicRedTeam](https://github.com/redcanaryco/invoke-atomicredteam). For each step, list the
available tests, pick one that matches the behaviour, then run it:

```powershell
Invoke-AtomicTest T1059.001 -ShowDetailsBrief
Invoke-AtomicTest T1059.001 -TestNumbers <n> -GetPrereqs
Invoke-AtomicTest T1059.001 -TestNumbers <n>
Invoke-AtomicTest T1059.001 -TestNumbers <n> -Cleanup
```

| Step | Technique | Atomic folder | Expected detection |
|---|---|---|---|
| S01 | T1059.001 PowerShell | [T1059.001](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1059.001/T1059.001.md) | `win_proc_powershell_encoded_command` |
| S02 | T1105 Ingress Tool Transfer | [T1105](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1105/T1105.md) | `win_proc_certutil_download` |
| S03 | T1053.005 Scheduled Task | [T1053.005](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1053.005/T1053.005.md) | `win_proc_schtasks_suspicious_create` |
| S04 | T1069.002 Domain Groups | [T1069.002](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1069.002/T1069.002.md) | `win_proc_net_privileged_group_recon` |
| S05 | T1003.001 LSASS Memory | [T1003.001](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.001/T1003.001.md) | `win_proc_access_lsass_memory` |
| S06 | T1558.003 Kerberoasting | [T1558.003](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1558.003/T1558.003.md) | `win_security_kerberoasting_rc4` |
| S07 | T1569.002 Service Execution | [T1569.002](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1569.002/T1569.002.md) | `win_proc_psexec_remote_execution` |
| S08 | T1543.003 Windows Service | [T1543.003](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1543.003/T1543.003.md) | `win_system_suspicious_service_install` |
| S09 | T1098 Account Manipulation | [T1098](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1098/T1098.md) | `win_security_member_added_local_admins` |
| S10 | T1562.001 Disable Tools | [T1562.001](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1562.001/T1562.001.md) | `win_proc_defender_tampering_powershell` |
| S11 | T1567.002 Exfil to Cloud | [T1567.002](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1567.002/T1567.002.md) | `win_proc_rclone_exfiltration` |
| S12 | T1490 Inhibit Recovery | [T1490](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1490/T1490.md) | `win_proc_inhibit_system_recovery` |
| S13 | T1070.001 Clear Logs | [T1070.001](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1070.001/T1070.001.md) | `win_security_audit_log_cleared` |

Then hunt across simulated and real data:

```bash
python -m lab hunt --index 'soc-lab-*'
```

Alerts on real events appear in the report with the ground truth `real endpoint`.
