# ---------------------------------------------------
# SIGMA RULE TEMPLATES (Real detection logic)
# ---------------------------------------------------

import datetime
import uuid
import yaml

SIGMA_TEMPLATES = {
    "T1110": {
        "title": "SSH Brute Force — Multiple Authentication Failures",
        "id": "c1f727c6-79df-4c3e-862d-965c71db621a",
        "status": "experimental",
        "description": "Detects SSH brute force via repeated auth failures from same source IP",
        "logsource": {
            "category": "authentication",
            "product": "linux"
        },
        "detection": {
            "selection": {
                "EventID": 4625,
                "process.name": "sshd"
            },
            "timeframe": "60s",
            "condition": "selection | count(source.ip) by source.ip > 5"
        },
        "falsepositives": [
            "Legitimate users with forgotten passwords",
            "Automated scripts with expired credentials"
        ],
        "level": "high",
        "tags": ["attack.credential_access", "attack.t1110", "attack.t1110.001"]
    },
    "T1078": {
        "title": "Valid Accounts Usage — Suspicious Login Time",
        "id": "e2c362a2-386f-4796-98c5-920f04e8d388",
        "status": "experimental",
        "description": "Detects successful logins outside normal business hours",
        "logsource": {
            "category": "authentication",
            "product": "windows"
        },
        "detection": {
            "selection": {
                "EventID": 4624,
                "LogonType": [2, 10]
            },
            "condition": "selection"
        },
        "falsepositives": [
            "Administrators working after hours",
            "Automated overnight maintenance tasks"
        ],
        "level": "medium",
        "tags": ["attack.initial_access", "attack.t1078"]
    },
    "T1190": {
        "title": "Public Facing Application Exploit — Suspicious Payload",
        "id": "31b26f74-601e-450b-b1eb-73d8e5ffebcb",
        "status": "test",
        "description": "Detects common exploit patterns in HTTP requests (e.g., JNDI, ../, Union Select)",
        "logsource": {
            "category": "webserver",
            "product": "apache"
        },
        "detection": {
            "selection": {
                "cs-uri-query|contains": ["jndi:ldap", "../../../../", "UNION SELECT"]
            },
            "condition": "selection"
        },
        "falsepositives": ["Security scanners (e.g., Nessus, Qualys)"],
        "level": "high",
        "tags": ["attack.initial_access", "attack.t1190"]
    },
    "T1595": {
        "title": "Reconnaissance Scanning — High Rate of 404s",
        "id": "76495be2-6e21-4d3b-9a41-118ba8ec7b09",
        "status": "experimental",
        "description": "Detects active scanning by monitoring for a high volume of 404 Not Found errors from a single IP",
        "logsource": {
            "category": "webserver",
            "product": "nginx"
        },
        "detection": {
            "selection": {
                "sc-status": 404
            },
            "timeframe": "1m",
            "condition": "selection | count(c-ip) by c-ip > 50"
        },
        "falsepositives": ["Broken links on popular pages", "Aggressive web crawlers"],
        "level": "low",
        "tags": ["attack.reconnaissance", "attack.t1595"]
    },
    "T1486": {
        "title": "Data Encrypted for Impact — Ransomware Extension",
        "id": "e6f4773c-cf3d-4c55-93df-40cb1f71dfbc",
        "status": "stable",
        "description": "Detects file writes with common ransomware extensions",
        "logsource": {
            "category": "file_event",
            "product": "windows"
        },
        "detection": {
            "selection": {
                "EventID": 11,
                "TargetFilename|endswith": [".encrypted", ".locked", ".wannacry", ".crypt"]
            },
            "condition": "selection"
        },
        "falsepositives": ["Legitimate encryption software (rare to use these exact extensions)"],
        "level": "critical",
        "tags": ["attack.impact", "attack.t1486"]
    },
    "T1505": {
        "title": "Server Software Component — Web Shell Upload",
        "id": "a90425cc-f1b2-4d2d-94c6-4d0f77ea53bc",
        "status": "experimental",
        "description": "Detects creation of scripting files (php, jsp, aspx) in web application directories by the web server process",
        "logsource": {
            "category": "file_event",
            "product": "linux"
        },
        "detection": {
            "selection": {
                "process.name": ["nginx", "apache2", "httpd", "tomcat"],
                "file.path|startswith": ["/var/www/html/", "/opt/tomcat/webapps/"],
                "file.extension": ["php", "jsp", "aspx"]
            },
            "condition": "selection"
        },
        "falsepositives": ["Legitimate application updates by the web server (e.g., WordPress plugin install)"],
        "level": "high",
        "tags": ["attack.persistence", "attack.t1505", "attack.t1505.003"]
    },
    "T1548": {
        "title": "Privilege Escalation — Sudo Usage by Unauthorized User",
        "id": "f5d75ba6-7b89-4e0d-b47e-8c3397960fc5",
        "status": "experimental",
        "description": "Detects execution of sudo by users not typically authorized or unexpected commands",
        "logsource": {
            "category": "process_creation",
            "product": "linux"
        },
        "detection": {
            "selection": {
                "process.name": "sudo",
                "process.command_line|contains": ["/bin/bash", "/bin/sh", "su -"]
            },
            "condition": "selection"
        },
        "falsepositives": ["Legitimate admin activities"],
        "level": "medium",
        "tags": ["attack.privilege_escalation", "attack.t1548", "attack.t1548.003"]
    },
    "T1046": {
        "title": "Network Service Scanning — Nmap Usage",
        "id": "6d3c3d5e-63f5-4d7a-8f7f-2877fb6a18d3",
        "status": "test",
        "description": "Detects the execution of nmap for discovery",
        "logsource": {
            "category": "process_creation",
            "product": "linux"
        },
        "detection": {
            "selection": {
                "process.name": "nmap"
            },
            "condition": "selection"
        },
        "falsepositives": ["Legitimate admin network scanning"],
        "level": "low",
        "tags": ["attack.discovery", "attack.t1046"]
    },
    "T1059": {
        "title": "Command and Scripting Interpreter — Shell Execution from Web Process",
        "id": "8e457799-a2c0-4a92-9bd6-1231c9084501",
        "status": "experimental",
        "description": "Detects web server or application workers spawning command shells",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection": {
            "selection": {
                "process.parent.name": ["nginx", "apache2", "httpd", "python", "node", "java"],
                "process.name": ["sh", "bash", "dash", "powershell.exe", "cmd.exe"]
            },
            "condition": "selection"
        },
        "level": "high",
        "tags": ["attack.execution", "attack.t1059"]
    },
    "T1068": {
        "title": "Exploitation for Privilege Escalation",
        "id": "d2139e0b-6f91-4d04-a813-d4c85591b99a",
        "status": "experimental",
        "description": "Detects local kernel or SUID exploitation patterns yielding elevated uid=0 shells",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection": {
            "selection": {"user.id": "0", "process.command_line|contains": ["pkexec", "dirtypipe", "sudoedit"]},
            "condition": "selection"
        },
        "level": "critical",
        "tags": ["attack.privilege_escalation", "attack.t1068"]
    },
    "T1552": {
        "title": "Unsecured Credentials — Cloud Metadata / Environment Secret Access",
        "id": "19d2b6ea-6f0f-4b75-8e93-c37909f2b12d",
        "status": "experimental",
        "description": "Detects requests to EC2 IMDSv1 credential endpoints or secret configuration files",
        "logsource": {"category": "proxy", "product": "aws"},
        "detection": {
            "selection": {"url.full|contains": ["169.254.169.254/latest/meta-data/iam", ".env", "credentials"]},
            "condition": "selection"
        },
        "level": "critical",
        "tags": ["attack.credential_access", "attack.t1552", "attack.t1552.005"]
    },
    "T1557": {
        "title": "Adversary-in-the-Middle — Relay / Host Header Poisoning",
        "id": "51c98542-bf8e-48e0-8df7-e90f7a85d3c2",
        "status": "experimental",
        "description": "Detects anomalous forwarding/host manipulation headers",
        "logsource": {"category": "webserver", "product": "nginx"},
        "detection": {
            "selection": {"http.request.headers|contains": ["X-Forwarded-Host", "X-Original-URL"]},
            "condition": "selection"
        },
        "level": "medium",
        "tags": ["attack.credential_access", "attack.t1557"]
    },
    "T1530": {
        "title": "Data from Cloud Storage Object — Anonymous S3 Bucket Enumeration",
        "id": "f4c9a271-50ab-4f29-a8fb-b71d73c0c802",
        "status": "experimental",
        "description": "Detects unauthenticated ListObjects / GetBucketAcl S3 API calls",
        "logsource": {"product": "aws", "service": "cloudtrail"},
        "detection": {
            "selection": {"eventSource": "s3.amazonaws.com", "eventName": ["ListBuckets", "ListObjects", "GetBucketAcl"]},
            "condition": "selection"
        },
        "level": "high",
        "tags": ["attack.collection", "attack.t1530"]
    },
    "T1098": {
        "title": "Account Manipulation — AWS IAM Policy Escalation",
        "id": "6f7d24e3-9214-4d0e-942c-b724ca9f5d01",
        "status": "experimental",
        "description": "Detects IAM CreatePolicyVersion, AttachUserPolicy, or PutUserPolicy actions",
        "logsource": {"product": "aws", "service": "cloudtrail"},
        "detection": {
            "selection": {
                "eventSource": "iam.amazonaws.com",
                "eventName": ["CreatePolicyVersion", "AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy", "UpdateAssumeRolePolicy"]
            },
            "condition": "selection"
        },
        "level": "critical",
        "tags": ["attack.persistence", "attack.t1098"]
    },
    "T1566": {
        "title": "Phishing — Malicious Link Click or Tracking Beacon Access",
        "id": "558ad01f-541e-4422-8f65-5f200e092a31",
        "status": "experimental",
        "description": "Detects access to suspicious credential harvesting links or external tracking beacons",
        "logsource": {"category": "proxy"},
        "detection": {
            "selection": {"cs-uri-path|contains": ["/track/open/", "/track/click/", "login-verify"]},
            "condition": "selection"
        },
        "level": "high",
        "tags": ["attack.initial_access", "attack.t1566"]
    },
    "T1071": {
        "title": "Application Layer Protocol — Periodic HTTP C2 Beaconing",
        "id": "74126fb9-4e11-40d4-a127-7cd3071d80aa",
        "status": "experimental",
        "description": "Detects outbound command-and-control beacons to non-standard domains or ports",
        "logsource": {"category": "proxy"},
        "detection": {
            "selection": {"http.method": ["GET", "POST"], "user_agent|contains": ["curl", "python-aiohttp"]},
            "condition": "selection"
        },
        "level": "high",
        "tags": ["attack.command_and_control", "attack.t1071"]
    },
    "T1041": {
        "title": "Exfiltration Over C2 Channel",
        "id": "1c06a1dc-53eb-4f2d-bd4d-5c38b062ab19",
        "status": "experimental",
        "description": "Detects anomalous outbound HTTP POST payloads resembling encoded data exfiltration",
        "logsource": {"category": "network_connection"},
        "detection": {
            "selection": {"bytes_out": ">1048576", "destination.port": [80, 443, 8443]},
            "condition": "selection"
        },
        "level": "high",
        "tags": ["attack.exfiltration", "attack.t1041"]
    },
    "T1020": {
        "title": "Automated Exfiltration",
        "id": "83db84d4-61cf-48e0-a6a4-b1c9581a036e",
        "status": "experimental",
        "description": "Detects scripted bulk transfer of sensitive archives or database dumps",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection": {
            "selection": {"process.name": ["curl", "scp", "rsync"], "process.command_line|contains": [".tar.gz", ".sql"]},
            "condition": "selection"
        },
        "level": "high",
        "tags": ["attack.exfiltration", "attack.t1020"]
    },
    "T1021": {
        "title": "Remote Services — Lateral Movement Attempt",
        "id": "0d92a55e-b9d8-4a34-8d61-cf94e6cb2e18",
        "status": "experimental",
        "description": "Detects lateral SSH/RDP/SMB connections initiated from compromised web tiers",
        "logsource": {"category": "network_connection"},
        "detection": {
            "selection": {"destination.port": [22, 445, 3389, 5985]},
            "condition": "selection"
        },
        "level": "medium",
        "tags": ["attack.lateral_movement", "attack.t1021"]
    },
    "T1053": {
        "title": "Scheduled Task/Job — Cron Persistence Creation",
        "id": "c72bf891-97a2-4a2b-af12-4031b35fe503",
        "status": "experimental",
        "description": "Detects writes to crontab or systemd timers for persistence",
        "logsource": {"category": "file_event", "product": "linux"},
        "detection": {
            "selection": {"file.path|startswith": ["/etc/cron", "/var/spool/cron"]},
            "condition": "selection"
        },
        "level": "high",
        "tags": ["attack.persistence", "attack.t1053"]
    },
    "T1083": {
        "title": "File and Directory Discovery",
        "id": "a7b1f0cc-034a-40e0-bc9d-1a95b3cf94f2",
        "status": "experimental",
        "description": "Detects directory traversal and sensitive file enumeration attempts",
        "logsource": {"category": "webserver"},
        "detection": {
            "selection": {"cs-uri-query|contains": ["/etc/passwd", "../", ".git/HEAD"]},
            "condition": "selection"
        },
        "level": "medium",
        "tags": ["attack.discovery", "attack.t1083"]
    },
    "T1087": {
        "title": "Account Discovery",
        "id": "e17bb44a-559e-4c71-8db5-45103d53eb22",
        "status": "experimental",
        "description": "Detects enumeration of OS users or application account endpoints",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection": {
            "selection": {"process.command_line|contains": ["/etc/passwd", "getent passwd", "id -a"]},
            "condition": "selection"
        },
        "level": "low",
        "tags": ["attack.discovery", "attack.t1087"]
    },
    "T1590": {
        "title": "Gather Victim Network Information",
        "id": "2c65256f-6b19-40b2-a1db-f9756ea811dc",
        "status": "experimental",
        "description": "Detects external DNS/service banner grabbing and topology discovery",
        "logsource": {"category": "dns"},
        "detection": {
            "selection": {"dns.question.type": ["ANY", "AXFR", "TXT"]},
            "condition": "selection"
        },
        "level": "low",
        "tags": ["attack.reconnaissance", "attack.t1590"]
    },
    "T1592": {
        "title": "Gather Victim Host Information",
        "id": "9f63de50-7b6f-41b3-90e8-6ad191f88f31",
        "status": "experimental",
        "description": "Detects HTTP server header and tech stack fingerprinting",
        "logsource": {"category": "webserver"},
        "detection": {
            "selection": {"cs-uri-path": ["/phpinfo.php", "/server-status", "/.well-known/security.txt"]},
            "condition": "selection"
        },
        "level": "low",
        "tags": ["attack.reconnaissance", "attack.t1592"]
    },
    "T1574": {
        "title": "Hijack Execution Flow — Shared Library Preload",
        "id": "bc14e870-e308-4f38-bf0d-b4ef5c9fd1c5",
        "status": "experimental",
        "description": "Detects LD_PRELOAD or writable PATH library hijacking attempts",
        "logsource": {"category": "process_creation", "product": "linux"},
        "detection": {
            "selection": {"process.env|contains": "LD_PRELOAD"},
            "condition": "selection"
        },
        "level": "high",
        "tags": ["attack.privilege_escalation", "attack.t1574"]
    },
    "T1611": {
        "title": "Escape to Host — Privileged Container Mount",
        "id": "7706cf1e-ec6a-43bb-9a7f-9b80be3bb982",
        "status": "experimental",
        "description": "Detects container breakout probes targeting host namespaces or docker.sock",
        "logsource": {"category": "file_event", "product": "linux"},
        "detection": {
            "selection": {"file.path|contains": ["/var/run/docker.sock", "/proc/1/root"]},
            "condition": "selection"
        },
        "level": "critical",
        "tags": ["attack.privilege_escalation", "attack.t1611"]
    },
    "T1195": {
        "title": "Supply Chain Compromise — Exposed Dependency Manifest",
        "id": "3df7499e-33c1-443a-9e08-79db1867ab44",
        "status": "experimental",
        "description": "Detects unauthorized probes for package manifests or dependency confusion targets",
        "logsource": {"category": "webserver"},
        "detection": {
            "selection": {"cs-uri-path|endswith": ["package.json", "requirements.txt", "pom.xml"]},
            "condition": "selection"
        },
        "level": "medium",
        "tags": ["attack.initial_access", "attack.t1195"]
    },
    "T1203": {
        "title": "Exploitation for Client Execution",
        "id": "f610f78d-2065-4323-9aa7-3d1d93f74d12",
        "status": "experimental",
        "description": "Detects SSTI or deserialization client/runtime code execution patterns",
        "logsource": {"category": "webserver"},
        "detection": {
            "selection": {"cs-uri-query|contains": ["{{7*7}}", "${7*7}", "__class__"]},
            "condition": "selection"
        },
        "level": "high",
        "tags": ["attack.execution", "attack.t1203"]
    },
    "T1490": {
        "title": "Inhibit System Recovery — Backup / Shadow Copy Deletion",
        "id": "6c449033-fd4b-45c5-a5cb-1071a83c36a7",
        "status": "experimental",
        "description": "Detects attempts to delete backups, snapshots, or volume shadow copies",
        "logsource": {"category": "process_creation", "product": "windows"},
        "detection": {
            "selection": {"process.command_line|contains": ["vssadmin delete shadows", "wbadmin delete"]},
            "condition": "selection"
        },
        "level": "critical",
        "tags": ["attack.impact", "attack.t1490"]
    },
    "T1498": {
        "title": "Network Denial of Service — Connection Flood",
        "id": "3aa82931-6d4c-4569-9bf3-7ccde9ab4021",
        "status": "experimental",
        "description": "Detects high-frequency HTTP/TCP request bursts from single source IP",
        "logsource": {"category": "webserver"},
        "detection": {
            "selection": {"sc-status": [429, 503]},
            "timeframe": "10s",
            "condition": "selection | count(c-ip) by c-ip > 200"
        },
        "level": "high",
        "tags": ["attack.impact", "attack.t1498"]
    },
    "T1499": {
        "title": "Endpoint Denial of Service — Resource Exhaustion",
        "id": "0a70f62d-84fa-4666-85de-1c1614c17a18",
        "status": "experimental",
        "description": "Detects application worker exhaustion or regex DoS patterns",
        "logsource": {"category": "webserver"},
        "detection": {
            "selection": {"http.response.time_ms": ">5000", "sc-status": 500},
            "condition": "selection"
        },
        "level": "medium",
        "tags": ["attack.impact", "attack.t1499"]
    },
}
# ---------------------------------------------------
# DYNAMIC SIGMA RULE GENERATOR
# ---------------------------------------------------


class SigmaGenerator:

    def __init__(self):
        self.supported_tactics = sorted(SIGMA_TEMPLATES.keys())

    # ------------------------------------------------
    # GENERATE RULE
    # ------------------------------------------------

    def generate_rule(
        self,
        finding: dict
    ):
        mitre_id = finding.get("mitre_id")
        if not mitre_id or mitre_id == "N/A":
            return None

        # Base ID without sub-technique for high-level matching
        base_id = mitre_id.split('.')[0]

        # Extract evidence or payload if available
        evidence = finding.get("evidence", "No evidence provided")

        # We will build a dynamic selection block based on the type of attack
        template = SIGMA_TEMPLATES.get(base_id) or SIGMA_TEMPLATES.get(mitre_id)
        selection = dict(template["detection"]["selection"]) if template else {}
        logsource = dict(template["logsource"]) if template else {}
        condition = template["detection"]["condition"] if template else "selection"
        title = template["title"] if template else f"Dynamic Rule for {mitre_id}"
        desc = finding.get("title", f"Detects {mitre_id} activity")
        level = str(finding.get("severity", "medium")).lower()

        if base_id == "T1110":
            title = "SSH Brute Force Detection"
            logsource = {"category": "authentication", "product": "linux"}
            selection = {"EventID": 4625, "process.name": "sshd"}
            condition = "selection | count(source.ip) by source.ip > 5"
            # Try to grab IP from evidence
            if "Target:" in evidence:
                target_ip = evidence.split("Target: ")[-1].split()[0]
                selection["destination.ip"] = target_ip

        elif base_id == "T1190":
            title = "Public Facing Application Exploit"
            logsource = {"category": "webserver", "product": "apache"}
            # Extract payload from evidence if possible
            payloads = []
            if "Payload:" in evidence:
                payload = evidence.split("Payload: ")[-1].split("\\n")[0].strip()
                payloads.append(payload)
            else:
                payloads = ["jndi:ldap", "../../../../", "UNION SELECT"]
            selection = {"cs-uri-query|contains": payloads}

        elif base_id == "T1505":
            title = "Web Shell Upload"
            logsource = {"category": "file_event", "product": "linux"}
            selection = {"process.name": ["nginx", "apache2", "httpd", "tomcat"]}
            if "Created:" in evidence:
                path = evidence.split("Created: ")[-1].strip()
                selection["file.path"] = path
            else:
                selection["file.extension"] = ["php", "jsp", "aspx"]

        elif base_id == "T1046":
            title = "Network Scanning Activity"
            logsource = {"category": "process_creation", "product": "linux"}
            selection = {"process.name": ["nmap", "masscan", "rustscan"]}
            if "Target:" in evidence:
                target_ip = evidence.split("Target: ")[-1].strip()
                selection["process.command_line|contains"] = target_ip

        elif base_id == "T1486":
            title = "Ransomware File Extension"
            logsource = {"category": "file_event", "product": "windows"}
            selection = {"EventID": 11, "TargetFilename|endswith": [".encrypted", ".locked"]}

        elif not template:
            # Generic template for unmapped/novel MITRE IDs
            title = f"Generic rule for {mitre_id}"
            logsource = {"category": "process_creation", "product": "windows"}
            selection = {"EventID": 1}

        # Construct the Sigma Dict
        rule_id = str(uuid.uuid4())
        date_str = datetime.datetime.now(datetime.timezone.utc).strftime("%Y/%m/%d")

        sigma_dict = {
            "title": title,
            "id": rule_id,
            "status": "experimental",
            "description": desc,
            "date": date_str,
            "author": "SecureForge BAS",
            "logsource": logsource,
            "detection": {
                "selection": selection,
                "condition": condition
            },
            "falsepositives": ["Legitimate administrative activity", "Security scanners"],
            "level": level,
            "tags": [f"attack.{base_id.lower()}"]
        }

        # Convert to YAML
        try:
            sigma_yaml = yaml.dump(sigma_dict, default_flow_style=False, sort_keys=False)
        except Exception:
            sigma_yaml = str(sigma_dict)

        return {
            "status": "success",
            "sigma_rule": sigma_yaml,
            "mitre_id": mitre_id
        }

    # ------------------------------------------------
    # GENERATE MULTIPLE
    # ------------------------------------------------

    def generate_rules(
        self,
        findings: list
    ):
        rules = []

        for finding in findings:
            generated = self.generate_rule(finding)
            if generated:
                rules.append(generated)

        return rules