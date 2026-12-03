# Scenario 01 - Phishing to Ransomware

> A human-operated intrusion modelled on the playbook used by many ransomware affiliates:
> commodity loader → hands-on-keyboard → domain credentials → file server → double extortion.
> Every event is in the lab; this write-up is the analyst's view of it.

## Environment

| Asset | Role |
|---|---|
| `WS01` | Finance workstation of `j.smith` (patient zero) |
| `DC01` | Domain controller for `corp.local` |
| `FS01` | File server holding `D:\Shares\Finance` |
| `adm.backup` | Over-privileged backup admin, logged on to WS01 earlier, so its credentials are cached in LSASS |
| `198.51.100.23` | Attacker infrastructure (documentation range) |

## Kill chain

```mermaid
flowchart TD
    A["S01 Invoice_Q4.docm<br/>WINWORD → powershell -enc"] --> B["S02 certutil -urlcache<br/>upd.exe from C2"]
    B --> C["S03 schtasks /create ONLOGON<br/>persistence"]
    C --> D["S04 net group 'Domain Admins'"]
    D --> E["S05 LSASS read<br/>adm.backup creds"]
    D --> F["S06 Kerberoast svc_mssql<br/>(DC01)"]
    E --> G["S07 PsExec → FS01"]
    G --> H["S08 smbexec-style service"]
    G --> I["S09 backdoor local admin"]
    I --> J["S10 Defender disabled"]
    J --> K["S11 rclone → MEGA"]
    K --> L["S12 vssadmin delete shadows"]
    L --> M["S13 Security log cleared"]
```

## Triage walkthrough

### 1. The first alert - T+00m, WS01

Two high-severity alerts fire on the same process: **Office Application Spawning Shell** and
**Suspicious PowerShell Encoded Command**.

- Decode the Base64 in `process.command_line`. It is a `Net.WebClient` download cradle pointing at `198.51.100.23`.
- Pivot: `host.name:WS01 AND @timestamp >= <alert time>`. The certutil download (S02) and the scheduled task (S03) follow within minutes.
- **Verdict:** true positive. Isolate WS01, block `198.51.100.23` at the proxy and firewall, and keep the document as evidence.

### 2. Is it spreading? - T+12m to T+20m

- `net group "Domain Admins" /domain` from a finance user is not normal behaviour. The attacker is looking for targets.
- LSASS access from `C:\Users\Public\upd.exe` means **assume every credential cached on WS01 is compromised**, including `adm.backup`.
- On DC01, a 4769 with `TicketEncryptionType 0x17` for `svc_mssql` coming from WS01's IP is Kerberoasting. Rotate the service account password to 25+ random characters and enforce AES.

### 3. Lateral movement - T+45m, FS01

- `PSEXESVC.exe` spawning `cmd.exe` as `adm.backup` on FS01, two minutes before a service with a `%COMSPEC% /Q /c ... \\127.0.0.1\C$\__output` path. Both are classic Impacket/PsExec artefacts.
- A new member in `Administrators` (S-1-5-32-544) is a backdoor for re-entry.
- **Containment:** disable `adm.backup` and the `support` account, reset krbtgt twice if there is any sign of DC compromise, and isolate FS01.

### 4. Actions on objective - T+55m to T+92m

- Defender exclusions and disabled real-time protection mean an encryptor is coming.
- `svchost64.exe` with `pe.original_file_name: rclone.exe` copying `D:\Shares\Finance` to `mega:` is **data exfiltration**, so this incident now has data breach notification implications.
- `vssadmin Delete Shadows` followed by a 1102 log clear means encryption is imminent or under way.

## Detection gaps and lessons

| Observation | Improvement |
|---|---|
| The phishing email itself is invisible to endpoint telemetry | Add mail gateway logs (attachment type `.docm`, external sender) |
| Network C2 to `198.51.100.23` is not detected | Ingest proxy/DNS logs and add a rule for newly seen domains or IPs contacted by LOLBins |
| Alerts fire per step; nothing ties them to one incident | Correlate in the SIEM: ≥3 distinct ATT&CK tactics on one host within 1h → critical incident |
| Rclone was renamed | The rule already uses `OriginalFileName` and `Description`; keep doing that for every LOLBin |
| `adm.backup` credentials were cached on a workstation | Tiered admin model and Protected Users group for privileged accounts |

## Reproduce

```bash
make demo
```

Then compare your own Kibana investigation with [`reports/sample-hunt-report.md`](../reports/sample-hunt-report.md).
