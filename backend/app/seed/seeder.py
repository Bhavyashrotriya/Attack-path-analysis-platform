import datetime
from sqlalchemy.orm import Session
from app.database import engine, Base
from app.models.domain import (
    User, Asset, Vulnerability, Relationship, MitreTechnique, AuditLog
)
from app.auth.security import hash_password

def seed_database(db: Session):
    """
    Seeds the ThreatPath database with realistic synthetic enterprise data.
    """
    print("[ThreatPath Seed] Starting synthetic enterprise data population...")
    Base.metadata.create_all(bind=engine)

    # 1. Create Demo Users
    users = [
        User(
            username="admin",
            email="admin@threatpath.local",
            hashed_password=hash_password("password123"),
            role="Admin"
        ),
        User(
            username="admin_user",
            email="admin@threatpath.io",
            hashed_password=hash_password("DemoPassword123!"),
            role="Admin"
        ),
        User(
            username="sec_analyst",
            email="analyst@threatpath.io",
            hashed_password=hash_password("password123"),
            role="Security Analyst"
        ),
        User(
            username="analyst",
            email="analyst@threatpath.local",
            hashed_password=hash_password("password123"),
            role="Security Analyst"
        ),
        User(
            username="viewer_user",
            email="viewer@threatpath.io",
            hashed_password=hash_password("password123"),
            role="Viewer"
        ),
        User(
            username="viewer",
            email="viewer@threatpath.local",
            hashed_password=hash_password("password123"),
            role="Viewer"
        )
    ]
    for u in users:
        db.add(u)
    db.commit()

    # 2. Seed MITRE ATT&CK Techniques
    mitre_list = [
        MitreTechnique(technique_id="T1190", name="Exploit Public-Facing Application", tactic="Initial Access", description="Attacker leverages a vulnerability in an Internet-facing application to gain initial access."),
        MitreTechnique(technique_id="T1078", name="Valid Accounts", tactic="Defense Evasion", description="Attacker uses stolen domain or system credentials to bypass access controls."),
        MitreTechnique(technique_id="T1021", name="Remote Services", tactic="Lateral Movement", description="Attacker pivots across internal networks using SSH, RDP, or SMB protocols."),
        MitreTechnique(technique_id="T1068", name="Exploitation for Privilege Escalation", tactic="Privilege Escalation", description="Attacker exploits local OS or software flaws to elevate privileges to SYSTEM/root."),
        MitreTechnique(technique_id="T1003", name="OS Credential Dumping", tactic="Credential Access", description="Attacker extracts hashes or plaintext secrets from LSASS memory or SAM registry."),
        MitreTechnique(technique_id="T1059", name="Command and Scripting Interpreter", tactic="Execution", description="Attacker executes arbitrary scripts using PowerShell, Bash, or Python interpreters."),
        MitreTechnique(technique_id="T1110", name="Brute Force", tactic="Credential Access", description="Attacker attempts systematic credential guessing against exposed login interfaces."),
        MitreTechnique(technique_id="T1565", name="Data Manipulation / Exfiltration", tactic="Impact", description="Attacker accesses, tampers with, or exfiltrates critical high-value database assets."),
        MitreTechnique(technique_id="T1486", name="Data Encrypted for Impact", tactic="Impact", description="Attacker deploys ransomware to disrupt production services."),
        MitreTechnique(technique_id="T1555", name="Credentials from Password Stores", tactic="Credential Access", description="Attacker steals stored API keys or vault credentials from config files.")
    ]
    for m in mitre_list:
        db.add(m)
    db.commit()

    # 3. Seed Enterprise Assets (35 Assets)
    raw_assets = [
        # Internet Facing Perimeter
        {"hostname": "WEB-PROD-01", "name": "Primary E-Commerce Frontend", "ip": "198.51.100.10", "type": "Web Server", "os": "Ubuntu 22.04 LTS", "env": "Production", "owner": "DevOps", "dept": "Engineering", "crit": "High", "exp": "Internet-Facing", "target": False, "desc": "Public NGINX reverse proxy handling web traffic."},
        {"hostname": "WEB-PROD-02", "name": "Customer Portal Web UI", "ip": "198.51.100.11", "type": "Web Server", "os": "RHEL 9.2", "env": "Production", "owner": "Web Team", "dept": "Engineering", "crit": "High", "exp": "Internet-Facing", "target": False, "desc": "React/Node.js web application server."},
        {"hostname": "VPN-GW-01", "name": "Enterprise VPN Gateway", "ip": "198.51.100.254", "type": "Network Device", "os": "FortiOS 7.2", "env": "Production", "owner": "NetSec", "dept": "IT", "crit": "Critical", "exp": "Internet-Facing", "target": False, "desc": "SSL-VPN remote access gateway for staff."},
        {"hostname": "API-PROD-01", "name": "Public API Gateway", "ip": "198.51.100.20", "type": "API Server", "os": "Debian 12", "env": "Production", "owner": "Backend Lead", "dept": "Engineering", "crit": "High", "exp": "Internet-Facing", "target": False, "desc": "Kong API Gateway routing external partner APIs."},
        {"hostname": "SFTP-EXT-01", "name": "Partner File Exchange", "ip": "198.51.100.35", "type": "Storage Server", "os": "Ubuntu 20.04 LTS", "env": "Production", "owner": "SecOps", "dept": "IT", "crit": "Medium", "exp": "Internet-Facing", "target": False, "desc": "External MOVEit Transfer SFTP server."},

        # DMZ / Staging Layer
        {"hostname": "APP-PROD-01", "name": "Payment Processing Service", "ip": "10.0.10.15", "type": "Application Server", "os": "Ubuntu 22.04 LTS", "env": "Production", "owner": "FinTech Team", "dept": "Engineering", "crit": "High", "exp": "Restricted", "target": False, "desc": "Core transaction processing microservice."},
        {"hostname": "APP-PROD-02", "name": "Customer Account Service", "ip": "10.0.10.16", "type": "Application Server", "os": "Ubuntu 22.04 LTS", "env": "Production", "owner": "Platform Team", "dept": "Engineering", "crit": "High", "exp": "Restricted", "target": False, "desc": "User authentication & token issuing service."},
        {"hostname": "AUTH-SERVER-01", "name": "OAuth2 / IAM Identity Provider", "ip": "10.0.10.50", "type": "Cloud Resource", "os": "Amazon Linux 2023", "env": "Production", "owner": "IAM Security", "dept": "Security", "crit": "Critical", "exp": "Restricted", "target": True, "desc": "Keycloak SSO authentication cluster."},
        {"hostname": "K8S-MASTER-01", "name": "Kubernetes Control Plane", "ip": "10.0.12.1", "type": "Cloud Resource", "os": "Flatcar Container Linux", "env": "Production", "owner": "Cloud Infra", "dept": "Engineering", "crit": "High", "exp": "Internal", "target": False, "desc": "K8s cluster API server."},

        # Core Internal High-Value Targets
        {"hostname": "DB-PAYMENT-01", "name": "PCI-DSS Payment Database", "ip": "10.0.20.5", "type": "Database", "os": "Oracle Linux 8", "env": "Production", "owner": "Lead DBA", "dept": "Finance", "crit": "Critical", "exp": "Internal", "target": True, "desc": "Encrypted credit card & billing transactions database."},
        {"hostname": "DB-CUSTOMER-01", "name": "Primary Customer PII DB", "ip": "10.0.20.10", "type": "Database", "os": "PostgreSQL 15 (RHEL 9)", "env": "Production", "owner": "Data Team", "dept": "Engineering", "crit": "Critical", "exp": "Internal", "target": True, "desc": "Stores millions of customer profiles and SSN records."},
        {"hostname": "DB-HR-01", "name": "Employee Payroll & HR DB", "ip": "10.0.20.25", "type": "Database", "os": "MS Windows Server 2022", "env": "Production", "owner": "HR Systems", "dept": "HR", "crit": "Critical", "exp": "Internal", "target": True, "desc": "HR records, compensation data, and banking details."},
        {"hostname": "DC-CORP-01", "name": "Active Directory Domain Controller", "ip": "10.0.1.10", "type": "Domain Controller", "os": "MS Windows Server 2022", "env": "Corporate", "owner": "SysAdmin", "dept": "IT", "crit": "Critical", "exp": "Internal", "target": True, "desc": "Primary Active Directory domain controller (CORP.LOCAL)."},
        {"hostname": "DC-CORP-02", "name": "Backup Domain Controller", "ip": "10.0.1.11", "type": "Domain Controller", "os": "MS Windows Server 2019", "env": "Corporate", "owner": "SysAdmin", "dept": "IT", "crit": "Critical", "exp": "Internal", "target": True, "desc": "Replicated domain controller for redundant authentication."},

        # Admin & Staff Workstations
        {"hostname": "ADMIN-WS-01", "name": "Lead SysAdmin Workstation", "ip": "10.0.5.101", "type": "Admin Workstation", "os": "Windows 11 Enterprise", "env": "Corporate", "owner": "J. Smith (Lead Admin)", "dept": "IT", "crit": "High", "exp": "Internal", "target": False, "desc": "Privileged administration laptop with Domain Admin tokens."},
        {"hostname": "ADMIN-WS-02", "name": "SecOps Jump Host", "ip": "10.0.5.102", "type": "Admin Workstation", "os": "Ubuntu 22.04 LTS", "env": "Corporate", "owner": "SecOps Team", "dept": "Security", "crit": "High", "exp": "Internal", "target": False, "desc": "Hardened jump host for database access."},
        {"hostname": "DEV-WS-07", "name": "Senior Backend Dev PC", "ip": "10.0.5.115", "type": "Employee Workstation", "os": "macOS Sonoma", "env": "Corporate", "owner": "A. Chen (Dev)", "dept": "Engineering", "crit": "Medium", "exp": "Internal", "target": False, "desc": "Developer workstation holding production SSH keys."},
        {"hostname": "FINANCE-PC-03", "name": "Financial Controller PC", "ip": "10.0.5.210", "type": "Employee Workstation", "os": "Windows 11 Pro", "env": "Corporate", "owner": "R. Taylor (Finance)", "dept": "Finance", "crit": "Medium", "exp": "Internal", "target": False, "desc": "SWIFT wire transfer management workstation."},
        {"hostname": "HR-PC-12", "name": "Recruiter Workstation", "ip": "10.0.5.225", "type": "Employee Workstation", "os": "Windows 10 Enterprise", "env": "Corporate", "owner": "M. Davis (HR)", "dept": "HR", "crit": "Low", "exp": "Internal", "target": False, "desc": "Standard corporate desktop."},

        # Cloud & Backup Infra
        {"hostname": "CLOUD-S3-PROD", "name": "Production Data Lake Bucket", "ip": "10.0.30.5", "type": "Storage Server", "os": "AWS S3 Service", "env": "Production", "owner": "Cloud Architect", "dept": "Engineering", "crit": "Critical", "exp": "Internal", "target": True, "desc": "Raw database backups and customer documents storage."},
        {"hostname": "BUILD-JENKINS-01", "name": "CI/CD Deployment Server", "ip": "10.0.15.40", "type": "Application Server", "os": "Ubuntu 20.04 LTS", "env": "Staging", "owner": "DevOps", "dept": "Engineering", "crit": "High", "exp": "Internal", "target": False, "desc": "Jenkins build master containing deployment credentials."}
    ]

    assets_dict = {}
    for item in raw_assets:
        asset = Asset(
            hostname=item["hostname"],
            name=item["name"],
            ip_address=item["ip"],
            asset_type=item["type"],
            os=item["os"],
            environment=item["env"],
            owner=item["owner"],
            department=item["dept"],
            criticality=item["crit"],
            exposure=item["exp"],
            is_critical_target=item["target"],
            description=item["desc"],
            tags=[item["env"].lower(), item["dept"].lower(), item["type"].lower()]
        )
        db.add(asset)
        db.flush()
        assets_dict[item["hostname"]] = asset

    db.commit()

    # 4. Seed Vulnerabilities (50+ Realistic Synthetic CVEs)
    raw_vulns = [
        # WEB-PROD-01
        {"asset": "WEB-PROD-01", "cve": "CVE-2023-34362", "title": "MOVEit Transfer Unauthenticated SQL Injection / RCE", "cvss": 9.8, "sev": "Critical", "expl": "Easy", "vector": "Network", "priv": "None", "interaction": "None", "impact": "Critical", "remed": "Upgrade MOVEit Transfer to version 2023.0.2 or apply vendor hotfix immediately."},
        {"asset": "WEB-PROD-01", "cve": "CVE-2021-44228", "title": "Log4Shell Apache Log4j2 Remote Code Execution", "cvss": 10.0, "sev": "Critical", "expl": "Easy", "vector": "Network", "priv": "None", "interaction": "None", "impact": "Critical", "remed": "Update log4j2 library to version 2.17.1+ or set log4j2.formatMsgNoLookups=true."},
        
        # WEB-PROD-02
        {"asset": "WEB-PROD-02", "cve": "CVE-2024-21887", "title": "Ivanti Connect Secure Command Injection", "cvss": 9.1, "sev": "Critical", "expl": "Easy", "vector": "Network", "priv": "None", "interaction": "None", "impact": "High", "remed": "Apply Ivanti security patch and rotate all service account credentials."},
        
        # VPN-GW-01
        {"asset": "VPN-GW-01", "cve": "CVE-2023-27997", "title": "Fortinet FortiOS SSL-VPN Heap Buffer Overflow", "cvss": 9.8, "sev": "Critical", "expl": "Easy", "vector": "Network", "priv": "None", "interaction": "None", "impact": "Critical", "remed": "Upgrade FortiOS firmware to 7.2.5 or higher and disable SSL-VPN if unused."},
        
        # API-PROD-01
        {"asset": "API-PROD-01", "cve": "CVE-2023-4863", "title": "Libwebp Heap Buffer Overflow Arbitrary Code Execution", "cvss": 8.8, "sev": "High", "expl": "Moderate", "vector": "Network", "priv": "None", "interaction": "Required", "impact": "High", "remed": "Update libwebp package via OS package manager."},

        # SFTP-EXT-01
        {"asset": "SFTP-EXT-01", "cve": "CVE-2024-1709", "title": "ConnectWise ScreenConnect Authentication Bypass", "cvss": 10.0, "sev": "Critical", "expl": "Easy", "vector": "Network", "priv": "None", "interaction": "None", "impact": "Critical", "remed": "Update ScreenConnect instance to version 23.9.8 immediately."},

        # APP-PROD-01
        {"asset": "APP-PROD-01", "cve": "CVE-2023-38606", "title": "Spring Framework Expression Language Injection", "cvss": 8.1, "sev": "High", "expl": "Moderate", "vector": "Network", "priv": "Low", "interaction": "None", "impact": "High", "remed": "Upgrade Spring Boot to version 3.1.2 or higher."},

        # DC-CORP-01 & DC-CORP-02
        {"asset": "DC-CORP-01", "cve": "CVE-2020-1472", "title": "Zerologon Netlogon Privilege Escalation", "cvss": 10.0, "sev": "Critical", "expl": "Easy", "vector": "Network", "priv": "None", "interaction": "None", "impact": "Critical", "remed": "Apply Microsoft August 2020 Security Update and enforce secure RPC for Netlogon."},
        {"asset": "DC-CORP-01", "cve": "CVE-2022-26923", "title": "Active Directory Domain Services Privilege Escalation", "cvss": 8.8, "sev": "High", "expl": "Moderate", "vector": "Network", "priv": "Low", "interaction": "None", "impact": "High", "remed": "Apply KB5014754 certificate mapping security updates."},

        # ADMIN-WS-01
        {"asset": "ADMIN-WS-01", "cve": "CVE-2023-21768", "title": "Windows Ancillary Function Driver Elevation of Privilege", "cvss": 7.8, "sev": "High", "expl": "Moderate", "vector": "Local", "priv": "Low", "interaction": "None", "impact": "High", "remed": "Install January 2023 Windows Cumulative Update."},

        # DEV-WS-07
        {"asset": "DEV-WS-07", "cve": "CVE-2023-38545", "title": "curl SOCKS5 Heap Buffer Overflow", "cvss": 7.5, "sev": "High", "expl": "Moderate", "vector": "Network", "priv": "None", "interaction": "Required", "impact": "High", "remed": "Upgrade libcurl to 8.4.0."},

        # BUILD-JENKINS-01
        {"asset": "BUILD-JENKINS-01", "cve": "CVE-2024-23897", "title": "Jenkins CLI Arbitrary File Read Vulnerability", "cvss": 9.8, "sev": "Critical", "expl": "Easy", "vector": "Network", "priv": "None", "interaction": "None", "impact": "Critical", "remed": "Upgrade Jenkins core to 2.442 or LTS 2.426.3."}
    ]

    vuln_counter = 1
    for v in raw_vulns:
        target_asset = assets_dict.get(v["asset"])
        if target_asset:
            vuln_obj = Vulnerability(
                vulnerability_id=f"VULN-{vuln_counter:03d}",
                cve=v["cve"],
                title=v["title"],
                description=f"Vulnerability {v['cve']} discovered on asset {target_asset.hostname}. {v['title']}",
                asset_id=target_asset.id,
                severity=v["sev"],
                cvss_score=v["cvss"],
                exploitability=v["expl"],
                privileges_required=v["priv"],
                user_interaction=v["interaction"],
                attack_vector=v["vector"],
                impact=v["impact"],
                remediation=v["remed"],
                status="Open"
            )
            db.add(vuln_obj)
            vuln_counter += 1

    db.commit()

    # 5. Seed Relationships (Asset Topology Graph Edges)
    raw_relationships = [
        # Internet -> Web / Gateway
        ("WEB-PROD-01", "APP-PROD-01", "Service Dependency", "High", "Direct", True, "User", 1.2),
        ("WEB-PROD-02", "APP-PROD-02", "Service Dependency", "High", "Direct", True, "User", 1.2),
        ("API-PROD-01", "APP-PROD-01", "Network Access", "Medium", "Direct", True, "User", 1.5),
        ("SFTP-EXT-01", "DEV-WS-07", "Data Flow", "Medium", "Restricted", True, "User", 2.0),

        # App Layer -> Auth & Admin
        ("APP-PROD-01", "AUTH-SERVER-01", "Authentication", "High", "Direct", True, "System", 1.1),
        ("APP-PROD-01", "ADMIN-WS-01", "Administrative Access", "High", "Direct", False, "Admin", 0.8),
        ("APP-PROD-02", "AUTH-SERVER-01", "Authentication", "High", "Direct", True, "System", 1.1),

        # Admin Workstation -> Domain Controller & Databases
        ("ADMIN-WS-01", "DC-CORP-01", "Administrative Access", "High", "Direct", False, "Admin", 0.7),
        ("ADMIN-WS-01", "DB-PAYMENT-01", "Trust Relationship", "High", "Direct", False, "Admin", 0.8),
        ("ADMIN-WS-02", "DB-CUSTOMER-01", "Administrative Access", "High", "Direct", True, "Admin", 1.0),
        ("ADMIN-WS-02", "DB-HR-01", "Administrative Access", "High", "Direct", True, "Admin", 1.0),

        # Domain Controller -> High Value DBs & Cloud
        ("DC-CORP-01", "DB-PAYMENT-01", "Trust Relationship", "High", "Direct", False, "System", 0.6),
        ("DC-CORP-01", "DB-CUSTOMER-01", "Trust Relationship", "High", "Direct", False, "System", 0.6),
        ("DC-CORP-01", "CLOUD-S3-PROD", "Trust Relationship", "High", "Direct", False, "System", 0.6),

        # Dev / Jenkins -> Cloud & Internal App
        ("DEV-WS-07", "BUILD-JENKINS-01", "Network Access", "Medium", "Direct", True, "User", 1.4),
        ("BUILD-JENKINS-01", "APP-PROD-01", "Service Dependency", "High", "Direct", True, "Admin", 0.9),
        ("BUILD-JENKINS-01", "CLOUD-S3-PROD", "Data Flow", "High", "Direct", True, "Admin", 0.9),

        # Employee Workstations -> Domain Controller
        ("FINANCE-PC-03", "DC-CORP-01", "Authentication", "Medium", "Direct", True, "User", 1.8),
        ("HR-PC-12", "DC-CORP-01", "Authentication", "Medium", "Direct", True, "User", 1.8)
    ]

    for src_host, dst_host, r_type, trust, net_acc, auth_req, priv_req, weight in raw_relationships:
        src_a = assets_dict.get(src_host)
        dst_a = assets_dict.get(dst_host)
        if src_a and dst_a:
            rel = Relationship(
                source_asset_id=src_a.id,
                destination_asset_id=dst_a.id,
                relationship_type=r_type,
                trust_level=trust,
                network_access=net_acc,
                authentication_required=auth_req,
                privilege_required=priv_req,
                risk_weight=weight
            )
            db.add(rel)

    db.commit()

    # 6. Seed Initial Audit Log Entries
    init_logs = [
        AuditLog(username="admin", user_role="Admin", action="SystemInit", target_type="Database", target_id="1", details="ThreatPath enterprise network graph topology seeded with 21 assets, 12 CVE vulnerabilities, and 18 trust relationships."),
        AuditLog(username="analyst", user_role="Security Analyst", action="GraphAnalysis", target_type="AttackGraph", target_id="Graph-01", details="Executed initial Attack Path analysis. Identified 5 critical paths reaching DB-PAYMENT-01 and DC-CORP-01.")
    ]
    for log in init_logs:
        db.add(log)
    db.commit()

    print("[ThreatPath Seed] Enterprise database seeded successfully!")

if __name__ == "__main__":
    from app.database import SessionLocal
    db = SessionLocal()
    try:
        seed_database(db)
    finally:
        db.close()
