"""Compliance / control mapping for incidents (guidance, not certification).

Maps observed ATT&CK techniques and response actions to widely used control
frameworks so an operator can export an incident view for review. This is a
mapping aid only — it does not claim PCI-DSS/ISO/NIST/GDPR certification.
"""
from __future__ import annotations

DISCLAIMER = ("Control mapping is guidance for human review only. It is not a compliance "
              "certification or legal advice; independent assessment is required.")

_BASE = {
    "NIST_CSF_2.0": ["ID.AM (Asset Management)", "DE.CM (Continuous Monitoring)",
                     "DE.AE (Adverse Event Analysis)", "RS.MA (Incident Management)",
                     "RS.AN (Incident Analysis)", "RS.CO (Communication & Reporting)"],
    "NIST_SP_800_61": ["Preparation", "Detection & Analysis", "Containment, Eradication & Recovery",
                       "Post-Incident Activity"],
    "ISO_27001_2022": ["A.5.24 Incident management planning and preparation",
                       "A.5.25 Assessment and decision on information security events",
                       "A.5.26 Response to information security incidents",
                       "A.8.16 Monitoring activities", "A.8.15 Logging"],
    "PCI_DSS_4.0": ["10.2 Audit logs", "10.4 Log review", "10.7 Log retention",
                    "12.10 Incident response", "11.5 Change/tamper detection"],
    "GDPR": ["Art. 32 Security of processing", "Art. 33 Notification of personal data breach (72h)"],
}

_BY_TECHNIQUE = {
    "T1110": {"NIST_CSF_2.0": ["PR.AA (Identity Management & Access Control)"],
              "ISO_27001_2022": ["A.5.17 Authentication information", "A.8.5 Secure authentication"],
              "PCI_DSS_4.0": ["8.3 Strong authentication", "8.3.1 MFA for all access into CDE"],
              "NIST_SP_800_61": ["Containment (block/rate-limit source, monitor)"]},
    "T1078": {"NIST_CSF_2.0": ["PR.AA (Identity Management & Access Control)"],
              "ISO_27001_2022": ["A.5.15 Access control", "A.5.16 Identity management"],
              "PCI_DSS_4.0": ["7.2 Access control", "8.2 User identification"],
              "NIST_SP_800_61": ["Analysis (credential/session review)"]},
    "T1548": {"NIST_CSF_2.0": ["PR.PS (Platform Security)"],
              "ISO_27001_2022": ["A.8.2 Privileged access rights", "A.8.18 Use of privileged utility programs"],
              "PCI_DSS_4.0": ["7.2.1 Privilege assignment", "10.2.1 Audit log details"]},
    "T1190": {"NIST_CSF_2.0": ["ID.RA (Risk Assessment)", "PR.PS (Platform Security)"],
              "ISO_27001_2022": ["A.8.8 Management of technical vulnerabilities", "A.8.26 Application security requirements"],
              "PCI_DSS_4.0": ["6.2 Secure software development", "6.3 Security vulnerabilities", "11.3 Vulnerability scanning"]},
    "T1046": {"NIST_CSF_2.0": ["DE.CM (Continuous Monitoring)"],
              "ISO_27001_2022": ["A.8.20 Network security", "A.8.21 Security of network services"],
              "PCI_DSS_4.0": ["11.3 Vulnerability scanning", "11.4 Penetration testing"]},
    "T1071": {"NIST_CSF_2.0": ["DE.CM (Continuous Monitoring)", "PR.PS (Platform Security)"],
              "ISO_27001_2022": ["A.8.20 Network security", "A.8.23 Web filtering"],
              "PCI_DSS_4.0": ["1.3 Restrict inbound/outbound traffic", "11.5 Detect/prevent tampering"]},
    "T1071.001": {"NIST_CSF_2.0": ["DE.CM (Continuous Monitoring)"],
                  "ISO_27001_2022": ["A.8.20 Network security", "A.8.23 Web filtering"],
                  "PCI_DSS_4.0": ["1.3 Restrict traffic", "10.2 Audit logs"]},
    "T1071.004": {"NIST_CSF_2.0": ["DE.CM (Continuous Monitoring)"],
                  "ISO_27001_2022": ["A.8.20 Network security", "A.8.23 Web filtering"],
                  "PCI_DSS_4.0": ["1.3 Restrict traffic", "10.2 Audit logs"]},
    "T1041": {"NIST_CSF_2.0": ["PR.DS (Data Security)", "DE.CM (Continuous Monitoring)"],
              "ISO_27001_2022": ["A.8.12 Data leakage prevention", "A.8.20 Network security"],
              "PCI_DSS_4.0": ["4.1 Strong cryptography", "12.5.2 Scope of PCI DSS", "12.10.4"],
              "GDPR": ["Art. 33 Notification of personal data breach (72h)"]},
    "T1486": {"NIST_CSF_2.0": ["PR.DS (Data Security)", "RS.MA", "RC.RP (Recovery Planning)"],
              "ISO_27001_2022": ["A.8.13 Information backup", "A.5.29 Security during disruption"],
              "PCI_DSS_4.0": ["12.10.1 Incident response plan", "12.10.2 Annual testing"],
              "NIST_SP_800_61": ["Containment (isolate host)", "Eradication", "Recovery from backups"]},
    "T1003": {"NIST_CSF_2.0": ["PR.AA (Identity Management & Access Control)", "PR.DS (Data Security)"],
              "ISO_27001_2022": ["A.8.2 Privileged access rights", "A.8.24 Use of cryptography"],
              "PCI_DSS_4.0": ["8.2 User identification", "8.3 Strong authentication", "3.5 Protect stored keys"]},
    "T1136": {"NIST_CSF_2.0": ["PR.AA (Identity Management & Access Control)"],
              "ISO_27001_2022": ["A.5.16 Identity management", "A.5.18 Access rights"],
              "PCI_DSS_4.0": ["8.2.1 Unique user IDs", "8.2.4 Account management"]},
    "T1070": {"NIST_CSF_2.0": ["DE.AE (Adverse Event Analysis)", "PR.PS (Platform Security)"],
              "ISO_27001_2022": ["A.8.15 Logging", "A.8.16 Monitoring activities"],
              "PCI_DSS_4.0": ["10.2 Audit logs", "10.5 Protect audit logs", "10.7 Log retention"]},
    "T1562": {"NIST_CSF_2.0": ["PR.PS (Platform Security)", "DE.CM (Continuous Monitoring)"],
              "ISO_27001_2022": ["A.8.9 Configuration management", "A.8.16 Monitoring activities"],
              "PCI_DSS_4.0": ["10.5 Protect audit logs", "10.5.1 Retain audit log history"]},
    "T1078.004": {"NIST_CSF_2.0": ["PR.AA (Identity Management & Access Control)"],
                  "ISO_27001_2022": ["A.5.15 Access control", "A.8.2 Privileged access rights"],
                  "PCI_DSS_4.0": ["7.2 Access control", "8.3 Strong authentication"]},
}

_BY_ACTION = {
    "isolate_host": {"NIST_SP_800_61": ["Containment (network isolation)"],
                     "ISO_27001_2022": ["A.8.20 Network security"],
                     "PCI_DSS_4.0": ["12.10.4 Containment"]},
    "block_ip": {"NIST_SP_800_61": ["Containment (block malicious source)"],
                 "PCI_DSS_4.0": ["1.3 Restrict traffic"]},
    "block_domain": {"NIST_SP_800_61": ["Containment (block malicious destination)"],
                     "PCI_DSS_4.0": ["1.3 Restrict traffic"]},
    "snapshot_evidence": {"NIST_SP_800_61": ["Detection & Analysis (evidence preservation)"],
                          "ISO_27001_2022": ["A.8.15 Logging", "A.5.28 Collection of evidence"],
                          "PCI_DSS_4.0": ["10.5 Protect audit logs"]},
    "disable_account": {"NIST_SP_800_61": ["Containment (disable compromised account)"],
                        "ISO_27001_2022": ["A.5.18 Access rights"],
                        "PCI_DSS_4.0": ["8.2.4 Account management"]},
    "rotate_credential": {"NIST_SP_800_61": ["Eradication (credential rotation)"],
                          "ISO_27001_2022": ["A.5.17 Authentication information"],
                          "PCI_DSS_4.0": ["8.3 Strong authentication"]},
    "kill_process": {"NIST_SP_800_61": ["Eradication (terminate malicious process)"],
                     "ISO_27001_2022": ["A.8.7 Protection against malware"]},
    "quarantine_file": {"NIST_SP_800_61": ["Containment/Eradication (quarantine file)"],
                        "ISO_27001_2022": ["A.8.7 Protection against malware"]},
}

_DATA_BREACH_TECHNIQUES = {"T1041", "T1048", "T1567"}


def map_incident(incident: dict, *, alerts: list[dict] | None = None,
                 actions: list[dict] | None = None) -> dict:
    techs: list[str] = []
    for ev in (incident or {}).get("events") or []:
        t = str(ev.get("technique") or "").strip().upper()
        if t and t not in techs:
            techs.append(t)
    for a in alerts or []:
        t = str(a.get("mitre_technique") or "").strip().upper()
        if t and t not in techs:
            techs.append(t)
    actions = actions if actions is not None else (incident or {}).get("response_actions") or []
    act_names = [str(a.get("action") or "") for a in actions]

    out: dict[str, list[str]] = {k: list(v) for k, v in _BASE.items()}
    for t in techs:
        base = t.split(".", 1)[0]
        mapping = _BY_TECHNIQUE.get(t) or _BY_TECHNIQUE.get(base)
        if not mapping:
            continue
        for fw, controls in mapping.items():
            for c in controls:
                if c not in out.setdefault(fw, []):
                    out[fw].append(c)
    for a in act_names:
        for fw, controls in (_BY_ACTION.get(a) or {}).items():
            for c in controls:
                if c not in out.setdefault(fw, []):
                    out[fw].append(c)
    breach = any(t.split(".", 1)[0] in _DATA_BREACH_TECHNIQUES for t in techs)
    if breach and "GDPR" in out:
        note = "Art. 33 Notification of personal data breach (72h)"
        if note not in out["GDPR"]:
            out["GDPR"].append(note)
    return {
        "incident_id": (incident or {}).get("id", ""),
        "techniques": techs,
        "actions": act_names,
        "frameworks": out,
        "data_breach_notification_required": breach,
        "disclaimer": DISCLAIMER,
    }
