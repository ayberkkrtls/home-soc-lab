<div align="center">

# 🧪 Home SOC Lab

### A laptop-sized SOC: Elastic SIEM, a simulated human-operated ransomware intrusion, and detection-as-code hunting it down

[![Purple team CI](https://github.com/ayberkkrtls/home-soc-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/ayberkkrtls/home-soc-lab/actions/workflows/ci.yml)
![Detected](https://img.shields.io/badge/attack%20steps%20detected-13%2F13-success)
![False positives](https://img.shields.io/badge/false%20positives-0-success)
![Elastic](https://img.shields.io/badge/Elastic-8.17-005571?logo=elasticsearch)
![ATT&CK](https://img.shields.io/badge/MITRE%20ATT%26CK-mapped-C8102E)
[![Detections](https://img.shields.io/badge/detections-detection--as--code-8A2BE2)](https://github.com/ayberkkrtls/detection-as-code)

</div>

---

`make demo` starts Elasticsearch and Kibana, replays a 13-step **phishing → credential theft →
lateral movement → exfiltration → ransomware** intrusion hidden in 400 events of normal
corporate activity, then hunts it with every rule from
[**detection-as-code**](https://github.com/ayberkkrtls/detection-as-code) and writes an analyst report.

The same exercise runs in **GitHub Actions** against a real Elasticsearch container on every push and
every week. If a detection stops catching an attack step, or starts alerting on benign activity, the build fails.

➡️ **[Sample hunt report](reports/sample-hunt-report.md)** · **[Scenario write-up](scenarios/01-phishing-to-ransomware.md)** · **[Connect a real Windows VM](endpoint/README.md)**

## Architecture

```mermaid
flowchart LR
    subgraph Telemetry
        SIM["Attack simulator<br/>lab/scenario.py"]
        BASE["Baseline + look-alikes<br/>lab/baseline.py"]
        VM["Windows VM (optional)<br/>Sysmon + Winlogbeat"]
    end
    subgraph SIEM["Docker: Elastic Stack"]
        ES[("Elasticsearch<br/>soc-lab-*")]
        KB["Kibana<br/>Discover / dashboards"]
    end
    DAC["detection-as-code<br/>(git submodule)<br/>Sigma → Lucene"]
    HUNT["lab hunt<br/>score vs ground truth"]
    REP["reports/hunt-report.md"]

    SIM --> ES
    BASE --> ES
    VM -.-> ES
    ES --> KB
    DAC --> HUNT
    ES --> HUNT
    HUNT --> REP
```

## The intrusion

| Time | Host | Tactic | What the attacker does | Caught by |
|---|---|---|---|---|
| T+00m | WS01 | Initial Access | Macro in `Invoice_Q4.docm` spawns hidden, encoded PowerShell | Office spawning shell · Encoded PowerShell |
| T+02m | WS01 | C2 | `certutil -urlcache` downloads the implant | Certutil download |
| T+05m | WS01 | Persistence | Logon scheduled task posing as a OneDrive updater | Suspicious schtasks |
| T+12m | WS01 | Discovery | `net group "Domain Admins" /domain` | Privileged group recon |
| T+15m | WS01 | Credential Access | Implant reads LSASS memory | LSASS access |
| T+20m | DC01 | Credential Access | Kerberoasting with RC4 tickets | Kerberoasting RC4 |
| T+45m | FS01 | Lateral Movement | PsExec with stolen admin credentials | PsExec-like service |
| T+47m | FS01 | Persistence | smbexec-style `%COMSPEC%` service | Suspicious service install |
| T+50m | FS01 | Persistence | Backdoor user added to local Administrators | Local admin group add |
| T+55m | FS01 | Defense Evasion | Defender real-time protection disabled | Defender tampering |
| T+70m | FS01 | Exfiltration | Renamed rclone copies the finance share to MEGA | Rclone exfiltration |
| T+90m | FS01 | Impact | `vssadmin delete shadows` | Inhibit system recovery |
| T+92m | FS01 | Defense Evasion | Security log cleared | Audit log cleared |

The baseline is not only noise: it contains **look-alikes** an over-broad rule would trip on, such as
`vssadmin list shadows`, `certutil -decode`, `schtasks /query`, Defender touching LSASS, RC4 tickets
for machine accounts and `rclone version`. A detection only passes if it stays silent on all of them.

## Quick start

Requirements: Docker (Docker Desktop, OrbStack or Colima) with about 3 GB RAM free, and Python 3.10+.

```bash
git clone --recurse-submodules https://github.com/ayberkkrtls/home-soc-lab.git
cd home-soc-lab
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
make demo
```

Then open Kibana at <http://localhost:5601>, go to **Discover → "SOC Lab - Windows"** and investigate yourself.
Try `labels.lab_step : S*` to see the ground truth, or start from a single alert and pivot on `host.name` and `process.parent.executable`.

| Command | What it does |
|---|---|
| `make up` | Start Elasticsearch + Kibana (bound to `127.0.0.1` only) |
| `make seed` | Load the index template, baseline activity and the attack |
| `make kibana` | Create the Kibana data view |
| `make hunt` | Run all detections → `reports/hunt-report.md` |
| `make test` | Offline tests, no Docker needed |
| `make reset` | Remove containers and data |

## How the scoring works

1. Every simulated event carries ground truth in `labels.lab_step` (`S01` … `S13`, or `baseline`).
2. `lab hunt` loads each compiled Elastic query from the `detections/` submodule and runs it as a `query_string` search.
3. A step counts as **detected** only if *all* of its expected rules fire on it. Any alert on a `baseline` event is a **false positive**.
4. `--strict` turns misses and false positives into a non-zero exit code, which is how CI enforces it.

There are two layers of tests:

- **Offline** (`tests/test_ground_truth.py`): the original Sigma rules are evaluated against the lab events. Each step must fire exactly its expected rules, and the baseline must fire none.
- **Online** (CI): the compiled Lucene queries run against real Elasticsearch, which proves field mappings and case handling work in the actual SIEM.

## Repository layout

```text
docker-compose.yml        Elasticsearch + Kibana (lab-only, security disabled, localhost)
elastic/                  Index template: ECS layout, case-insensitive keywords
lab/events.py             Winlogbeat-shaped ECS builders (Sysmon 1/10, Security 4769/4732/1102, System 7045)
lab/scenario.py           The 13-step intrusion with ATT&CK ground truth
lab/baseline.py           Seeded benign activity and look-alikes
lab/hunt.py               Detection runner and report generator
detections/               detection-as-code (git submodule)
endpoint/                 Sysmon + Winlogbeat + Atomic Red Team guide for a real VM
scenarios/                Analyst write-ups
reports/                  Hunt reports (sample from CI committed)
```

## Roadmap

- [ ] Wazuh profile (`docker compose --profile wazuh`) using the same scenario
- [ ] Linux scenario with auditd: reverse shell, cron persistence, SSH key implant
- [ ] Kibana dashboard export (attack timeline and alert triage)
- [ ] Elastic Security detection rules deployed automatically from detection-as-code
- [ ] Second scenario: cloud intrusion in AWS (CloudTrail)

## Safety

Security is disabled to keep the lab simple. Keep the ports bound to `127.0.0.1`, or to a
host-only adapter when a lab VM ships logs, and never expose the stack to a real network.
Run Atomic Red Team tests only on isolated, disposable VMs.
