"""
AD Scanner - Аналог PingCastle
Сканирование Active Directory на уязвимости

Дипломная работа - Исследование методов постэксплуатации
"""

import ldap3
from ldap3 import Server, Connection, ALL, NTLM, SUBTREE
from dataclasses import dataclass
from typing import List, Dict, Optional
from enum import Enum
import json
import datetime


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Finding:
    title: str
    severity: Severity
    description: str
    affected_objects: List[str]
    remediation: str
    mitre_attack: Optional[str] = None


class ADScanner:
    """
    Сканер Active Directory на уязвимости и мисконфигурации
    Аналог PingCastle для исследовательских целей
    """

    def __init__(self, dc_ip: str, domain: str, username: str, password: str):
        self.dc_ip = dc_ip
        self.domain = domain
        self.username = username
        self.password = password
        self.conn = None
        self.base_dn = self._domain_to_dn(domain)
        self.findings: List[Finding] = []

    def _domain_to_dn(self, domain: str) -> str:
        """Конвертация домена в DN формат"""
        return ",".join([f"DC={part}" for part in domain.split(".")])

    def connect(self) -> bool:
        """Подключение к DC через LDAP"""
        try:
            server = Server(self.dc_ip, get_info=ALL)
            self.conn = Connection(
                server,
                user=f"{self.domain}\\{self.username}",
                password=self.password,
                authentication=NTLM,
                auto_bind=True
            )
            print(f"[+] Connected to {self.dc_ip}")
            return True
        except Exception as e:
            print(f"[-] Connection failed: {e}")
            return False

    # ============== Проверки паролей ==============

    def check_kerberoastable(self) -> List[str]:
        """
        Поиск аккаунтов с SPN (Kerberoastable)
        MITRE: T1558.003
        """
        print("[*] Checking for Kerberoastable accounts...")

        self.conn.search(
            self.base_dn,
            '(&(objectClass=user)(servicePrincipalName=*)(!(objectClass=computer)))',
            attributes=['sAMAccountName', 'servicePrincipalName', 'memberOf']
        )

        kerberoastable = []
        for entry in self.conn.entries:
            user = str(entry.sAMAccountName)
            spns = entry.servicePrincipalName.values
            kerberoastable.append({
                "user": user,
                "spns": list(spns)
            })

        if kerberoastable:
            self.findings.append(Finding(
                title="Kerberoastable Accounts Found",
                severity=Severity.HIGH,
                description=f"Found {len(kerberoastable)} accounts with SPNs that can be Kerberoasted",
                affected_objects=[k["user"] for k in kerberoastable],
                remediation="Use strong passwords (25+ chars) for service accounts, use gMSA accounts",
                mitre_attack="T1558.003"
            ))

        return kerberoastable

    def check_asrep_roastable(self) -> List[str]:
        """
        Поиск аккаунтов без Kerberos pre-authentication
        MITRE: T1558.004
        """
        print("[*] Checking for AS-REP Roastable accounts...")

        # DONT_REQ_PREAUTH = 0x400000 = 4194304
        self.conn.search(
            self.base_dn,
            '(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=4194304))',
            attributes=['sAMAccountName']
        )

        asrep_users = [str(entry.sAMAccountName) for entry in self.conn.entries]

        if asrep_users:
            self.findings.append(Finding(
                title="AS-REP Roastable Accounts",
                severity=Severity.HIGH,
                description=f"Found {len(asrep_users)} accounts with Kerberos pre-auth disabled",
                affected_objects=asrep_users,
                remediation="Enable Kerberos pre-authentication for all accounts",
                mitre_attack="T1558.004"
            ))

        return asrep_users

    # ============== Проверки делегирования ==============

    def check_unconstrained_delegation(self) -> List[str]:
        """
        Поиск компьютеров/пользователей с unconstrained delegation
        MITRE: T1558.001
        """
        print("[*] Checking for Unconstrained Delegation...")

        # TRUSTED_FOR_DELEGATION = 0x80000 = 524288
        self.conn.search(
            self.base_dn,
            '(&(objectClass=computer)(userAccountControl:1.2.840.113556.1.4.803:=524288))',
            attributes=['sAMAccountName', 'dNSHostName']
        )

        unconstrained = [str(entry.dNSHostName) for entry in self.conn.entries
                         if 'DC' not in str(entry.sAMAccountName).upper()]

        if unconstrained:
            self.findings.append(Finding(
                title="Unconstrained Delegation Enabled",
                severity=Severity.CRITICAL,
                description="Computers with unconstrained delegation can impersonate any user",
                affected_objects=unconstrained,
                remediation="Disable unconstrained delegation, use constrained delegation or RBCD",
                mitre_attack="T1558.001"
            ))

        return unconstrained

    def check_constrained_delegation(self) -> List[Dict]:
        """
        Поиск аккаунтов с constrained delegation
        """
        print("[*] Checking for Constrained Delegation...")

        self.conn.search(
            self.base_dn,
            '(msDS-AllowedToDelegateTo=*)',
            attributes=['sAMAccountName', 'msDS-AllowedToDelegateTo']
        )

        constrained = []
        for entry in self.conn.entries:
            constrained.append({
                "account": str(entry.sAMAccountName),
                "delegate_to": list(entry['msDS-AllowedToDelegateTo'].values)
            })

        if constrained:
            self.findings.append(Finding(
                title="Constrained Delegation Configured",
                severity=Severity.MEDIUM,
                description=f"Found {len(constrained)} accounts with constrained delegation",
                affected_objects=[c["account"] for c in constrained],
                remediation="Review delegation settings, ensure principle of least privilege",
                mitre_attack="T1558"
            ))

        return constrained

    # ============== Проверки ACL ==============

    def check_dangerous_acls(self) -> List[Dict]:
        """
        Поиск опасных ACL на критичных объектах
        MITRE: T1222.001
        """
        print("[*] Checking for dangerous ACLs...")

        # Права которые ищем
        dangerous_rights = [
            "GenericAll",
            "GenericWrite",
            "WriteOwner",
            "WriteDACL",
            "AllExtendedRights",
            "ForceChangePassword"
        ]

        dangerous_acls = []

        # Проверяем ACL на Domain Admins, Enterprise Admins, Schema Admins
        critical_groups = ["Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators"]

        for group in critical_groups:
            self.conn.search(
                self.base_dn,
                f'(cn={group})',
                attributes=['nTSecurityDescriptor']
            )
            # Здесь должен быть парсинг SD, упрощаем для примера

        if dangerous_acls:
            self.findings.append(Finding(
                title="Dangerous ACLs on Critical Objects",
                severity=Severity.CRITICAL,
                description="Non-admin users have dangerous permissions on critical AD objects",
                affected_objects=[a["object"] for a in dangerous_acls],
                remediation="Review and remove unnecessary permissions",
                mitre_attack="T1222.001"
            ))

        return dangerous_acls

    # ============== Проверки ADCS ==============

    def check_adcs_vulnerabilities(self) -> List[Dict]:
        """
        Проверка уязвимостей Active Directory Certificate Services
        ESC1-ESC8
        """
        print("[*] Checking for ADCS vulnerabilities...")

        adcs_findings = []

        # Поиск CA серверов
        self.conn.search(
            f"CN=Enrollment Services,CN=Public Key Services,CN=Services,CN=Configuration,{self.base_dn}",
            '(objectClass=pKIEnrollmentService)',
            attributes=['cn', 'dNSHostName', 'certificateTemplates']
        )

        for entry in self.conn.entries:
            ca_name = str(entry.cn)
            templates = entry.certificateTemplates.values if entry.certificateTemplates else []

            # Проверка ESC1: Template allows SAN
            # Проверка ESC2: Template allows any purpose
            # Проверка ESC3: Enrollment agent templates
            # ...упрощённо

            adcs_findings.append({
                "ca": ca_name,
                "templates": list(templates),
                "vulnerabilities": []  # Здесь список найденных ESC
            })

        return adcs_findings

    # ============== Проверки устаревших протоколов ==============

    def check_legacy_protocols(self) -> Dict:
        """
        Проверка использования устаревших протоколов
        """
        print("[*] Checking for legacy protocols...")

        legacy = {
            "ntlmv1_allowed": False,
            "smb1_enabled": False,
            "llmnr_enabled": False,
            "des_kerberos": []
        }

        # Проверка аккаунтов с DES Kerberos
        # USE_DES_KEY_ONLY = 0x200000
        self.conn.search(
            self.base_dn,
            '(&(objectClass=user)(userAccountControl:1.2.840.113556.1.4.803:=2097152))',
            attributes=['sAMAccountName']
        )

        legacy["des_kerberos"] = [str(e.sAMAccountName) for e in self.conn.entries]

        if legacy["des_kerberos"]:
            self.findings.append(Finding(
                title="DES Kerberos Encryption Enabled",
                severity=Severity.HIGH,
                description="Accounts using weak DES encryption for Kerberos",
                affected_objects=legacy["des_kerberos"],
                remediation="Disable DES encryption, use AES",
                mitre_attack="T1558"
            ))

        return legacy

    # ============== Проверки привилегированных аккаунтов ==============

    def check_privileged_accounts(self) -> Dict:
        """
        Анализ привилегированных аккаунтов
        """
        print("[*] Analyzing privileged accounts...")

        priv_groups = [
            "Domain Admins",
            "Enterprise Admins",
            "Schema Admins",
            "Administrators",
            "Account Operators",
            "Backup Operators",
            "Print Operators",
            "Server Operators"
        ]

        results = {}

        for group in priv_groups:
            self.conn.search(
                self.base_dn,
                f'(&(objectClass=group)(cn={group}))',
                attributes=['member']
            )

            if self.conn.entries:
                members = self.conn.entries[0].member.values if self.conn.entries[0].member else []
                results[group] = {
                    "count": len(members),
                    "members": [m.split(',')[0].replace('CN=', '') for m in members]
                }

        # Проверка на слишком много админов
        domain_admins_count = results.get("Domain Admins", {}).get("count", 0)
        if domain_admins_count > 5:
            self.findings.append(Finding(
                title="Too Many Domain Admins",
                severity=Severity.MEDIUM,
                description=f"Found {domain_admins_count} Domain Admins (recommended: < 5)",
                affected_objects=results["Domain Admins"]["members"],
                remediation="Review and reduce number of privileged accounts",
                mitre_attack="T1078.002"
            ))

        return results

    # ============== Запуск всех проверок ==============

    def run_all_checks(self) -> List[Finding]:
        """Запуск всех проверок"""
        print("\n" + "="*60)
        print("   AD Scanner - Security Assessment")
        print("="*60 + "\n")

        self.check_kerberoastable()
        self.check_asrep_roastable()
        self.check_unconstrained_delegation()
        self.check_constrained_delegation()
        self.check_dangerous_acls()
        self.check_adcs_vulnerabilities()
        self.check_legacy_protocols()
        self.check_privileged_accounts()

        return self.findings

    # ============== Генерация отчёта ==============

    def generate_report(self, output_file: str = "ad_scan_report.html"):
        """Генерация HTML отчёта"""

        severity_colors = {
            Severity.CRITICAL: "#dc3545",
            Severity.HIGH: "#fd7e14",
            Severity.MEDIUM: "#ffc107",
            Severity.LOW: "#28a745",
            Severity.INFO: "#17a2b8"
        }

        # Подсчёт по severity
        stats = {s: 0 for s in Severity}
        for f in self.findings:
            stats[f.severity] += 1

        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>AD Security Scan Report - {self.domain}</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
        .header {{ background: linear-gradient(135deg, #1a1a2e, #16213e); color: white;
                   padding: 30px; border-radius: 10px; margin-bottom: 30px; }}
        .stats {{ display: flex; gap: 20px; margin: 20px 0; }}
        .stat-box {{ padding: 20px; border-radius: 10px; color: white; text-align: center; flex: 1; }}
        .finding {{ background: white; padding: 20px; border-radius: 10px;
                    margin: 15px 0; box-shadow: 0 2px 5px rgba(0,0,0,0.1); }}
        .severity {{ display: inline-block; padding: 5px 15px; border-radius: 20px;
                     color: white; font-weight: bold; margin-bottom: 10px; }}
        .objects {{ background: #f8f9fa; padding: 10px; border-radius: 5px;
                    margin: 10px 0; font-family: monospace; }}
        .remediation {{ border-left: 4px solid #28a745; padding-left: 15px;
                        margin-top: 15px; color: #155724; }}
        .mitre {{ font-size: 12px; color: #666; margin-top: 10px; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>Active Directory Security Assessment</h1>
        <p>Domain: {self.domain}</p>
        <p>Scan Date: {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>

    <div class="stats">
        <div class="stat-box" style="background: {severity_colors[Severity.CRITICAL]}">
            <h2>{stats[Severity.CRITICAL]}</h2>
            <p>Critical</p>
        </div>
        <div class="stat-box" style="background: {severity_colors[Severity.HIGH]}">
            <h2>{stats[Severity.HIGH]}</h2>
            <p>High</p>
        </div>
        <div class="stat-box" style="background: {severity_colors[Severity.MEDIUM]}">
            <h2>{stats[Severity.MEDIUM]}</h2>
            <p>Medium</p>
        </div>
        <div class="stat-box" style="background: {severity_colors[Severity.LOW]}">
            <h2>{stats[Severity.LOW]}</h2>
            <p>Low</p>
        </div>
    </div>

    <h2>Findings</h2>
"""

        for finding in sorted(self.findings, key=lambda x: list(Severity).index(x.severity)):
            html += f"""
    <div class="finding">
        <span class="severity" style="background: {severity_colors[finding.severity]}">
            {finding.severity.value.upper()}
        </span>
        <h3>{finding.title}</h3>
        <p>{finding.description}</p>

        <div class="objects">
            <strong>Affected Objects ({len(finding.affected_objects)}):</strong><br>
            {', '.join(finding.affected_objects[:10])}
            {'... and more' if len(finding.affected_objects) > 10 else ''}
        </div>

        <div class="remediation">
            <strong>Remediation:</strong> {finding.remediation}
        </div>

        {f'<div class="mitre">MITRE ATT&CK: {finding.mitre_attack}</div>' if finding.mitre_attack else ''}
    </div>
"""

        html += """
</body>
</html>
"""

        with open(output_file, 'w') as f:
            f.write(html)

        print(f"\n[+] Report saved to: {output_file}")

        return output_file


# ============== CLI ==============

if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="AD Scanner - Active Directory Security Assessment")
    parser.add_argument("-dc", "--dc-ip", required=True, help="Domain Controller IP")
    parser.add_argument("-d", "--domain", required=True, help="Domain name (e.g., corp.local)")
    parser.add_argument("-u", "--username", required=True, help="Username")
    parser.add_argument("-p", "--password", required=True, help="Password")
    parser.add_argument("-o", "--output", default="ad_scan_report.html", help="Output file")

    args = parser.parse_args()

    scanner = ADScanner(args.dc_ip, args.domain, args.username, args.password)

    if scanner.connect():
        scanner.run_all_checks()
        scanner.generate_report(args.output)

        print("\n" + "="*60)
        print(f"   Scan completed! Found {len(scanner.findings)} issues")
        print("="*60)
