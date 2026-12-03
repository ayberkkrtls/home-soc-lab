"""Builders for Windows telemetry in ECS, shaped like Winlogbeat output.

Only the fields a SOC analyst (and the detections) actually use are emitted, but
names and layout follow Winlogbeat's Sysmon / Security / System modules.
"""
from __future__ import annotations

import ntpath
from datetime import datetime
from itertools import count

DOMAIN = "CORP"
_pid = count(4100, 7)
_record = count(100000)

SYSMON = ("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-Sysmon", "sysmon")
SECURITY = ("Security", "Microsoft-Windows-Security-Auditing", "security")
SYSTEM = ("System", "Service Control Manager", "system")


def _base(ts: datetime, host: str, channel: tuple, code: int, action: str, label: str, **extra) -> dict:
    chan, provider, module = channel
    doc = {
        "@timestamp": ts.isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "agent": {"type": "winlogbeat", "version": "8.17.0"},
        "ecs": {"version": "8.11.0"},
        "host": {"name": host, "hostname": host, "os": {"family": "windows", "platform": "windows"}},
        "event": {"code": str(code), "module": module, "action": action, "provider": provider},
        "winlog": {"channel": chan, "provider_name": provider, "event_id": str(code),
                   "computer_name": f"{host}.corp.local", "record_id": str(next(_record)), "event_data": {}},
        "labels": {"lab_step": label},
    }
    for key, value in extra.items():
        doc[key] = value
    return doc


def process_start(ts, host, user, image, cmdline, parent_image, parent_cmdline="", original_name=None,
                  description=None, label="baseline") -> dict:
    """Sysmon Event ID 1 - process creation."""
    doc = _base(ts, host, SYSMON, 1, "Process Create (rule: ProcessCreate)", label)
    name = ntpath.basename(image)
    doc["event"].update({"category": ["process"], "type": ["start"], "kind": "event"})
    doc["user"] = {"name": user, "domain": DOMAIN}
    doc["process"] = {
        "pid": next(_pid), "executable": image, "name": name, "command_line": cmdline,
        "working_directory": "C:\\Windows\\system32\\",
        "parent": {"pid": next(_pid), "executable": parent_image, "name": ntpath.basename(parent_image),
                   "command_line": parent_cmdline or ntpath.basename(parent_image)},
        "pe": {"original_file_name": original_name or name, **({"description": description} if description else {})},
    }
    doc["winlog"]["event_data"] = {"Image": image, "CommandLine": cmdline, "ParentImage": parent_image,
                                   "OriginalFileName": original_name or name, "User": f"{DOMAIN}\\{user}"}
    doc["message"] = f"Process Create: {cmdline}"
    return doc


def process_access(ts, host, source_image, target_image, granted_access, label="baseline") -> dict:
    """Sysmon Event ID 10 - process accessed."""
    doc = _base(ts, host, SYSMON, 10, "Process accessed (rule: ProcessAccess)", label)
    doc["event"].update({"category": ["process"], "type": ["access"], "kind": "event"})
    doc["process"] = {"executable": source_image, "name": ntpath.basename(source_image), "pid": next(_pid)}
    doc["winlog"]["event_data"] = {"SourceImage": source_image, "TargetImage": target_image,
                                   "GrantedAccess": granted_access, "CallTrace": "C:\\Windows\\SYSTEM32\\ntdll.dll+9d4c4"}
    doc["message"] = f"Process accessed: {source_image} -> {target_image} ({granted_access})"
    return doc


def kerberos_service_ticket(ts, dc, account, service, enc_type, client_ip, status="0x0", label="baseline") -> dict:
    """Security 4769 - a Kerberos service ticket was requested."""
    doc = _base(ts, dc, SECURITY, 4769, "kerberos-service-ticket-requested", label)
    doc["event"].update({"category": ["authentication"], "type": ["start"], "outcome": "success" if status == "0x0" else "failure"})
    doc["user"] = {"name": account, "domain": DOMAIN}
    doc["service"] = {"name": service}
    doc["source"] = {"ip": client_ip}
    doc["winlog"]["event_data"] = {"TargetUserName": f"{account}@CORP.LOCAL", "ServiceName": service,
                                   "TicketEncryptionType": enc_type, "TicketOptions": "0x40810000",
                                   "Status": status, "IpAddress": f"::ffff:{client_ip}"}
    doc["message"] = f"A Kerberos service ticket was requested for {service} by {account}"
    return doc


def local_group_member_added(ts, host, actor, member, group, group_sid, label="baseline") -> dict:
    """Security 4732 - a member was added to a security-enabled local group."""
    doc = _base(ts, host, SECURITY, 4732, "added-member-to-group", label)
    doc["event"].update({"category": ["iam"], "type": ["group", "change"]})
    doc["user"] = {"name": actor, "domain": DOMAIN}
    doc["group"] = {"name": group, "id": group_sid}
    doc["winlog"]["event_data"] = {"MemberName": member, "TargetUserName": group, "TargetSid": group_sid,
                                   "SubjectUserName": actor, "SubjectDomainName": DOMAIN}
    doc["message"] = f"A member was added to a security-enabled local group: {member} -> {group}"
    return doc


def audit_log_cleared(ts, host, actor, label="baseline") -> dict:
    """Security 1102 - the audit log was cleared."""
    doc = _base(ts, host, ("Security", "Microsoft-Windows-Eventlog", "security"), 1102, "audit-log-cleared", label)
    doc["user"] = {"name": actor, "domain": DOMAIN}
    doc["winlog"]["event_data"] = {"SubjectUserName": actor, "SubjectDomainName": DOMAIN}
    doc["message"] = "The audit log was cleared."
    return doc


def eventlog_service_event(ts, host, code, label="baseline") -> dict:
    """Benign Microsoft-Windows-Eventlog events (e.g. 1100 service shutdown)."""
    doc = _base(ts, host, ("Security", "Microsoft-Windows-Eventlog", "security"), code, "eventlog-service", label)
    doc["message"] = "The event logging service has shut down." if code == 1100 else "Eventlog service event"
    return doc


def service_installed(ts, host, service_name, image_path, account="LocalSystem", label="baseline") -> dict:
    """System 7045 - a service was installed in the system."""
    doc = _base(ts, host, SYSTEM, 7045, "service-installed", label)
    doc["event"].update({"category": ["configuration"], "type": ["creation"]})
    doc["service"] = {"name": service_name}
    doc["winlog"]["event_data"] = {"ServiceName": service_name, "ImagePath": image_path,
                                   "ServiceType": "user mode service", "StartType": "demand start",
                                   "AccountName": account}
    doc["message"] = f"A service was installed in the system: {service_name} ({image_path})"
    return doc
