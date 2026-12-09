"""ConfigAudit — offline review of network device configurations.

Give it the saved configurations of switches, routers and firewalls (``show running-config``, ``show configuration``,
FortiGate / Palo Alto / MikroTik exports): it recognises the vendor and reports the weaknesses a configuration review
looks for — reversible or clear-text passwords, SNMP communities, Telnet / HTTP management, management open to any
address, missing AAA / logging / NTP, idle sessions that never time out, any-to-any firewall rules.

Nothing is sent over the network. Secrets found in a configuration are never printed: only their kind and line number."""
from __future__ import annotations

import asyncio
import os
import re

from . import __version__
from . import _core as core

COLUMNS = [("file", "FILE"), ("vendor", "VENDOR"), ("hostname", "HOSTNAME"), ("version", "VERSION"), ("lines", "LINES"),
           ("issues", "ISSUES")]
EXTENSIONS = (".txt", ".cfg", ".conf", ".config", ".log", ".rsc", ".xml", ".set", ".backup", "")
WEAK_COMMUNITIES = {"public", "private", "community", "cisco", "admin", "snmp", "monitor", "manager", "secret", "test", "default"}


# --------------------------------------------------------------------------- vendor detection

def detect(text: str) -> str:
    t = text[:200000]
    if re.search(r"(?m)^config system global\s*$", t) or "#config-version=FG" in t:
        return "fortigate"
    if "<config version=" in t and ("<devices>" in t or "<mgt-config>" in t) or re.search(r"(?m)^set deviceconfig ", t):
        return "paloalto"
    if re.search(r"(?m)^/(ip|system|interface) ", t) and "# by RouterOS" in t or re.search(r"(?m)^# .* by RouterOS", t):
        return "mikrotik"
    if re.search(r"(?m)^(set )?system (host-name|root-authentication|services)", t) or re.search(r"(?m)^system \{", t):
        return "junos"
    if re.search(r"(?m)^ASA Version|^: Saved\s*$|^PIX Version", t):
        return "asa"
    if re.search(r"(?m)^(hostname|interface|line vty|ip route|router |version \d|feature |vlan \d)", t):
        if re.search(r"(?m)^feature ", t):
            return "nxos"
        if re.search(r"(?m)^; J\d|^hostname \".*\"$|^vlan \d+\s*$\n\s+name ", t) and "!" not in t[:2000]:
            return "procurve"
        return "ios"
    return ""


# --------------------------------------------------------------------------- findings helper

class Review:
    def __init__(self, path: str, vendor: str, text: str):
        self.path, self.vendor, self.text = path, vendor, text
        self.lines = text.splitlines()
        self.findings: list = []
        self.hostname = ""
        self.version = ""

    def where(self) -> str:
        return "%s%s" % (self.hostname + " " if self.hostname else "", "(" + os.path.basename(self.path) + ")")

    def grep(self, pattern: str, flags=re.M | re.I) -> list:
        """[(line number, line)] matching pattern."""
        rx = re.compile(pattern, flags)
        return [(i + 1, ln) for i, ln in enumerate(self.lines) if rx.search(ln)]

    def has(self, pattern: str) -> bool:
        return bool(re.search(pattern, self.text, re.M | re.I))

    def add(self, check, title, sev, detail, hits=None, fix=""):
        ev = {"file": self.path, "vendor": self.vendor}
        if hits:
            ev["lines"] = [n for n, _ in hits][:30]
        self.findings.append(core.Finding(self.where(), None, check, title, sev, detail, ev, fix))


def lines_of(hits) -> str:
    n = [str(x) for x, _ in hits[:12]]
    return "line%s %s%s" % ("s" if len(hits) > 1 else "", ", ".join(n), "…" if len(hits) > 12 else "")


# --------------------------------------------------------------------------- Cisco IOS / IOS-XE / NX-OS / ASA

def review_cisco(r: Review) -> None:
    m = re.search(r"(?m)^hostname (\S+)", r.text)
    r.hostname = m.group(1).strip('"') if m else ""
    m = re.search(r"(?m)^(?:version|ASA Version|NXOS: version) (\S+)", r.text)
    r.version = m.group(1) if m else ""
    asa = r.vendor == "asa"

    h = r.grep(r"^\s*(enable password|username \S+ password 0|username \S+ password [^57 ]|password 0 |"
               r"\s+password (?!7 |5 |8 |9 |encrypted)\S+$)")
    h = [x for x in h if " secret " not in x[1] and not re.search(r"password (5|8|9|encrypted|pbkdf2|\*+)\b", x[1])]
    if h and not asa:
        r.add("cfg-cleartext-password", "Clear-text passwords in the configuration", "high",
              "Passwords are stored without any encoding (%s). Anyone who reads a backup, a TFTP transfer or a support "
              "ticket has them." % lines_of(h), h, "Use 'secret' with type 8 / 9 (PBKDF2 / scrypt) for every local account and enable.")
    h = r.grep(r"\b(password|key|key-string|authentication-key|ip ospf message-digest-key \d+ md5) 7 \S+")
    if h:
        r.add("cfg-type7-password", "Cisco type 7 passwords (reversible)", "high",
              "Type 7 is an encoding, not a hash: every such value is decoded instantly by public tools (%s)." % lines_of(h), h,
              "Replace with 'secret 9' (local users / enable) and rotate the affected passwords and keys.")
    h = r.grep(r"^\s*(enable secret 5|username \S+ (privilege \d+ )?secret 5)")
    if h:
        r.add("cfg-type5-hash", "MD5 (type 5) password hashes", "medium",
              "Type 5 is salted MD5, fast to crack offline (%s)." % lines_of(h), h, "Re-set the secrets as type 9 (scrypt) or 8 (PBKDF2).")
    if not asa and not r.has(r"^service password-encryption") and r.grep(r"^\s*(line |username ).*password "):
        r.add("cfg-no-password-encryption", "'service password-encryption' is off", "low",
              "Line and user passwords are shown in clear in 'show running-config'.", None, "Enable 'service password-encryption' (and use secrets).")

    snmp = r.grep(r"^\s*snmp-server community (\S+)")
    for n, ln in snmp:
        comm = ln.split()[2]
        rw = bool(re.search(r"\b(RW|rw)\b", ln))
        weak = comm.lower() in WEAK_COMMUNITIES
        acl = bool(re.search(r"\b(RO|RW|ro|rw)\s+\S+", ln) and len(ln.split()) > 4)
        sev = "critical" if rw and (weak or not acl) else "high" if rw or weak else "medium"
        r.add("cfg-snmp-community", "SNMPv1/v2c community%s%s" % (" with write access" if rw else "", " that is a default name" if weak else ""),
              sev, "Line %d defines an SNMP community (%s%s%s). Communities travel in clear text; %s" % (
                  n, "read-write" if rw else "read-only", ", default / guessable name" if weak else "", ", no access list" if not acl else "",
                  "with write access the device configuration can be replaced remotely." if rw else "read access discloses the "
                  "interfaces, routes, ARP tables and often the full configuration."),
              [(n, ln)], "Use SNMPv3 with authPriv; if v2c must stay, read-only with a long random community and an ACL.")
    snmp_asa = r.grep(r"^snmp-server host \S+ \S+ community ") if asa else []
    if snmp_asa:
        r.add("cfg-snmp-community", "SNMPv1/v2c community on the firewall", "medium", "SNMP communities on %s." % lines_of(snmp_asa),
              snmp_asa, "Use SNMPv3.")

    if asa:
        for svc, sev in (("telnet", "high"), ("ssh", "medium"), ("http", "medium")):
            h = r.grep(r"^%s 0\.0\.0\.0 0\.0\.0\.0 \S+" % svc) + r.grep(r"^%s 0 0 \S+" % svc)
            if h:
                r.add("cfg-mgmt-any", "%s management allowed from any address" % svc.upper(), sev if svc != "telnet" else "high",
                      "'%s' accepts connections from 0.0.0.0/0 (%s)." % (svc, lines_of(h)), h,
                      "Allow management only from the management network.")
        h = r.grep(r"^access-list \S+ (extended )?permit ip any4? any4?\b")
        if h:
            r.add("cfg-any-any-rule", "Firewall rule permits any to any", "high", "%s permit all IP traffic." % lines_of(h), h,
                  "Replace with rules for the required services only.")
        return

    vty = re.findall(r"(?ms)^line vty[^\n]*\n((?:[ \t]+[^\n]*\n?)*)", r.text)
    telnet = any(re.search(r"transport input (telnet|all)", b) or ("transport input" not in b and not re.search(r"(?m)^ip ssh ", r.text)) for b in vty)
    if vty and telnet:
        h = r.grep(r"transport input (telnet|all)")
        r.add("cfg-telnet", "Telnet management enabled on the VTY lines", "high",
              "Telnet sends the administrator's credentials and session in clear text (%s)." % (lines_of(h) if h else "no 'transport input' restriction"),
              h, "'transport input ssh' on every line vty.")
    if vty and not any("access-class" in b for b in vty):
        r.add("cfg-vty-no-acl", "VTY lines without an access-class", "medium",
              "Remote management is reachable from every address that can route to the device.", None,
              "Apply 'access-class <mgmt-acl> in' to every line vty.")
    if any(re.search(r"exec-timeout 0( 0)?\b", b) for b in vty) or r.grep(r"^\s*exec-timeout 0 0"):
        h = r.grep(r"exec-timeout 0( 0)?\s*$")
        r.add("cfg-no-session-timeout", "Management sessions never time out", "low", "exec-timeout 0 (%s)." % lines_of(h), h,
              "exec-timeout 10 0 (or less).")
    if r.has(r"^ip http server") and not r.has(r"^no ip http server"):
        h = r.grep(r"^ip http server")
        r.add("cfg-http-server", "Plain HTTP management server enabled", "medium",
              "The web interface answers over clear-text HTTP (%s)." % lines_of(h), h,
              "'no ip http server'; use 'ip http secure-server' with an access class, or disable the web UI.")
    if r.has(r"^ip ssh version 1") or (r.has(r"^ip ssh ") and not r.has(r"^ip ssh version 2") and r.vendor == "ios"):
        r.add("cfg-ssh-v1", "SSH version 1 allowed", "medium", "Without 'ip ssh version 2' the device also accepts the broken SSHv1.",
              r.grep(r"^ip ssh"), "ip ssh version 2")
    if r.vendor == "ios" and not r.has(r"^aaa new-model"):
        r.add("cfg-no-aaa", "No AAA (local line passwords only)", "medium",
              "Without 'aaa new-model' logins are not tied to personal accounts or a TACACS+/RADIUS server: no accountability, "
              "shared passwords.", None, "aaa new-model with TACACS+ / RADIUS and a local fallback account.")
    if not r.has(r"^logging (host |server |\d+\.\d+\.\d+\.\d+)") and not r.has(r"^logging trap"):
        r.add("cfg-no-remote-logging", "No remote syslog server", "low", "Events stay on the device and are lost on reboot or tampering.",
              None, "logging host <siem>")
    if not r.has(r"^(ntp server|ntp peer|sntp server)"):
        r.add("cfg-no-ntp", "No NTP server", "low", "Without time synchronisation log timestamps cannot be correlated.", None, "ntp server <ip>")
    for pat, title in ((r"^ip source-route", "IP source routing enabled"), (r"^service (tcp|udp)-small-servers", "Small TCP/UDP servers enabled"),
                       (r"^ip finger|^service finger", "Finger service enabled"), (r"^ip bootp server", "BOOTP server enabled")):
        h = r.grep(pat)
        if h:
            r.add("cfg-legacy-service", title, "low", "%s (%s)." % (title, lines_of(h)), h, "Disable it.")
    if r.has(r"^cdp run") or (r.vendor == "ios" and not r.has(r"^no cdp run")):
        r.add("cfg-cdp", "CDP enabled globally", "info", "CDP announces model, IOS version and addresses to every neighbour.",
              None, "'no cdp run', or 'no cdp enable' on user-facing ports.")
    h = r.grep(r"^\s*(permit ip any any|permit ip 0\.0\.0\.0 255\.255\.255\.255 any|\d+ permit ip any any|access-list \S+ (extended )?permit ip any any)")
    if h:
        r.add("cfg-any-any-rule", "Access list permits any to any", "medium", "%s permit all IP traffic." % lines_of(h), h,
              "Restrict the ACL to the required sources, destinations and ports.")
    if r.vendor == "nxos":
        h = r.grep(r"^feature telnet")
        if h:
            r.add("cfg-telnet", "Telnet feature enabled", "high", "feature telnet (%s)." % lines_of(h), h, "no feature telnet")


# --------------------------------------------------------------------------- Juniper

def review_junos(r: Review) -> None:
    m = re.search(r"(?m)host-name ([^;\s]+)", r.text)
    r.hostname = m.group(1) if m else ""
    m = re.search(r"(?m)^(?:set )?version ([^;\s]+)", r.text)
    r.version = m.group(1) if m else ""
    h = r.grep(r"\$9\$")
    if h:
        r.add("cfg-reversible-secret", "Juniper $9$ secrets (reversible)", "high",
              "$9$ values (RADIUS / TACACS secrets, SNMP, keys) are reversibly obfuscated (%s)." % lines_of(h), h,
              "Rotate the secrets; protect configuration backups as secrets.")
    h = r.grep(r"(encrypted-password \"\$1\$)")
    if h:
        r.add("cfg-type5-hash", "MD5-crypt ($1$) account passwords", "medium", "%s." % lines_of(h), h, "Re-set them (SHA-512 is the default).")
    h = r.grep(r"services (telnet|\{[^}]*telnet)|^\s*telnet;")
    if h:
        r.add("cfg-telnet", "Telnet service enabled", "high", "system services telnet (%s)." % lines_of(h), h, "delete system services telnet")
    h = r.grep(r"web-management http\b|services web-management http") or (r.grep(r"^\s+http\s*[{;]") if r.has(r"web-management") else [])
    if h:
        r.add("cfg-http-server", "J-Web over plain HTTP", "medium", "%s." % lines_of(h), h, "Use https only, restricted to the management network.")
    h = r.grep(r"snmp community (\S+)|^\s*community (\S+) \{")
    for n, ln in h:
        name = re.search(r"community \"?([^\"\s;{]+)", ln).group(1)
        rw = "read-write" in r.text[r.text.find(ln):r.text.find(ln) + 300]
        r.add("cfg-snmp-community", "SNMP community%s" % (" with write access" if rw else ""),
              "critical" if rw else "high" if name.lower() in WEAK_COMMUNITIES else "medium",
              "Line %d: SNMPv1/v2c community%s." % (n, " (default name)" if name.lower() in WEAK_COMMUNITIES else ""), [(n, ln)], "Use SNMPv3.")
    if r.has(r"root-login allow|ssh \{[^}]*root-login allow") or ((r.has(r"services ssh") or r.has(r"^\s+ssh\s*[;{]")) and not r.has(r"root-login deny")):
        r.add("cfg-root-ssh", "root may log in over SSH", "medium", "SSH root-login is not denied.", r.grep(r"root-login"),
              "set system services ssh root-login deny")
    if not r.has(r"syslog host|syslog \{[^}]*host"):
        r.add("cfg-no-remote-logging", "No remote syslog server", "low", "No 'system syslog host'.", None, "set system syslog host <siem> any any")
    if not r.has(r"ntp server|ntp \{"):
        r.add("cfg-no-ntp", "No NTP server", "low", "No 'system ntp server'.", None, "set system ntp server <ip>")


# --------------------------------------------------------------------------- FortiGate

def forti_blocks(text: str, section: str) -> list:
    """[(name, body)] of 'edit' entries in 'config <section>'."""
    m = re.search(r"(?ms)^\s*config %s\s*$(.*?)^\s*end\s*$" % re.escape(section), text)
    if not m:
        return []
    return re.findall(r"(?ms)^\s*edit \"?([^\"\n]+)\"?\s*$(.*?)^\s*next\s*$", m.group(1))


def review_fortigate(r: Review) -> None:
    m = re.search(r"set hostname \"?([^\"\n]+)", r.text)
    r.hostname = m.group(1) if m else ""
    m = re.search(r"#config-version=([^:\n]+)", r.text)
    r.version = m.group(1) if m else ""
    for name, body in forti_blocks(r.text, "system interface"):
        acc = re.search(r"set allowaccess ([^\n]+)", body)
        if not acc:
            continue
        a = acc.group(1).split()
        for svc, sev in (("telnet", "high"), ("http", "medium")):
            if svc in a:
                r.add("cfg-telnet" if svc == "telnet" else "cfg-http-server", "%s administration on interface %s" % (svc.upper(), name), sev,
                      "Interface '%s' allows %s (%s)." % (name, " ".join(a), svc), r.grep(r"set allowaccess .*\b%s\b" % svc),
                      "Remove %s from allowaccess; administer over HTTPS / SSH from a management interface." % svc)
    for name, body in forti_blocks(r.text, "system admin"):
        if not re.search(r"set trusthost\d", body):
            r.add("cfg-mgmt-any", "Administrator '%s' has no trusted hosts" % name, "medium",
                  "Without trusthost entries the account can log in from any address that reaches an admin interface.", None,
                  "set trusthost1 <mgmt-net>")
    m = re.search(r"set admintimeout (\d+)", r.text)
    if m and int(m.group(1)) > 30:
        r.add("cfg-no-session-timeout", "Admin idle timeout of %s minutes" % m.group(1), "low", "Long idle timeout.", None, "set admintimeout 10")
    for name, body in forti_blocks(r.text, "firewall policy"):
        def g(k, body=body):
            m = re.search(r"set %s ([^\n]+)" % k, body)
            return m.group(1) if m else ""
        if '"all"' in g("srcaddr") and '"all"' in g("dstaddr") and '"ALL"' in g("service") and "accept" in (g("action") or "accept") \
                and "disable" not in g("status"):
            r.add("cfg-any-any-rule", "Firewall policy %s accepts any to any, all services" % name, "high",
                  "Policy %s (%s -> %s) allows every service between all addresses." % (name, g("srcintf"), g("dstintf")), None,
                  "Restrict sources, destinations and services.")
    for name, body in forti_blocks(r.text, "system snmp community"):
        nm = re.search(r"set name \"?([^\"\n]+)", body)
        n = nm.group(1) if nm else name
        r.add("cfg-snmp-community", "SNMP community '%s'" % ("default name" if n.lower() in WEAK_COMMUNITIES else "set"),
              "high" if n.lower() in WEAK_COMMUNITIES else "medium", "SNMPv1/v2c community configured.", None, "Use SNMPv3.")
    if not r.has(r"config log syslogd setting[\s\S]*?set status enable") and not r.has(r"config log fortianalyzer setting[\s\S]*?set status enable"):
        r.add("cfg-no-remote-logging", "No remote logging (syslog / FortiAnalyzer)", "low", "Logs stay on the unit.", None, "Enable syslogd or FortiAnalyzer.")
    if r.has(r"set admin-https-ssl-versions [^\n]*tlsv1-0") or r.has(r"set ssl-min-proto-version (SSLv3|TLSv1-0|TLSv1-1)"):
        r.add("cfg-weak-tls", "Old TLS versions allowed on the admin interface", "medium", "TLS 1.0 / 1.1 enabled.", None, "TLS 1.2+ only.")


# --------------------------------------------------------------------------- Palo Alto

def review_paloalto(r: Review) -> None:
    m = re.search(r"<hostname>([^<]+)</hostname>|set deviceconfig system hostname (\S+)", r.text)
    r.hostname = (m.group(1) or m.group(2)) if m else ""
    m = re.search(r"<config version=\"([^\"]+)\"", r.text)
    r.version = m.group(1) if m else ""
    for svc, tag, sev in (("telnet", "disable-telnet", "high"), ("http", "disable-http", "medium")):
        if re.search(r"<%s>no</%s>|service %s no" % (tag, tag, tag), r.text):
            r.add("cfg-%s" % ("telnet" if svc == "telnet" else "http-server"), "%s management enabled" % svc.upper(), sev,
                  "deviceconfig service %s is 'no'." % tag, r.grep(tag), "Disable %s; use HTTPS / SSH." % svc)
    for prof in re.findall(r"(?s)<entry name=\"([^\"]+)\">\s*(?:<[^>]+>\s*)*?<(?:telnet|http)>yes</(?:telnet|http)>", r.text):
        r.add("cfg-mgmt-profile", "Interface management profile '%s' allows Telnet / HTTP" % prof, "medium", "Profile enables clear-text management.",
              None, "Allow only HTTPS / SSH / ping.")
    if r.has(r"<mgt-config>") and not r.has(r"<permitted-ip>") and not r.has(r"permitted-ip "):
        r.add("cfg-mgmt-any", "Management interface has no permitted-IP list", "medium", "Any address can reach the management plane.",
              None, "Add permitted-ip entries.")
    rules = "".join(re.findall(r"(?s)<rules>(.*?)</rules>", r.text))
    for name, body in re.findall(r"(?s)<entry name=\"([^\"]+)\"[^>]*>(.*?)</entry>", rules):
        if "<action>allow</action>" not in body:
            continue
        anyof = lambda t: re.search(r"<%s>\s*<member>any</member>\s*</%s>" % (t, t), body)
        if anyof("source") and anyof("destination") and anyof("application") and (anyof("service") or "application-default" not in body):
            r.add("cfg-any-any-rule", "Security rule '%s' allows any to any, any application" % name, "high",
                  "Rule '%s' allows everything." % name, None, "Restrict zones, addresses, applications and services.")
    if r.has(r"<community-string>|snmp-community-string|<version><v2c>"):
        r.add("cfg-snmp-community", "SNMPv2c configured", "medium", "SNMPv2c community on the firewall.", None, "Use SNMPv3.")


# --------------------------------------------------------------------------- MikroTik / HPE ProCurve

def review_mikrotik(r: Review) -> None:
    m = re.search(r"set name=(\S+)", r.text[r.text.find("/system identity"):] if "/system identity" in r.text else "")
    r.hostname = m.group(1) if m else ""
    m = re.search(r"by RouterOS (\S+)", r.text)
    r.version = m.group(1) if m else ""
    block = re.search(r"(?ms)^/ip service\s*$(.*?)(?=^/)", r.text + "\n/")
    svc = block.group(1) if block else ""
    for name, sev in (("telnet", "high"), ("ftp", "high"), ("www", "medium"), ("api", "medium")):
        enabled = True
        m = re.search(r"set (?:\[ find )?(?:name=)?%s\b[^\n]*" % name, svc)
        if m and "disabled=yes" in m.group(0):
            enabled = False
        if enabled:
            r.add("cfg-%s" % ("telnet" if name == "telnet" else "legacy-service"), "RouterOS %s service enabled" % name, sev,
                  "/ip service %s is not disabled (enabled by default)." % name, None, "/ip service disable %s" % name)
    if r.has(r"/snmp community[\s\S]*?name=public") or r.has(r"set \[ find default=yes \] .*name=public"):
        r.add("cfg-snmp-community", "SNMP community 'public'", "high", "Default community.", None, "Change it or use SNMPv3.")


def review_procurve(r: Review) -> None:
    m = re.search(r"(?m)^hostname \"?([^\"\n]+)", r.text)
    r.hostname = m.group(1) if m else ""
    if not r.has(r"^no telnet-server"):
        r.add("cfg-telnet", "Telnet server enabled", "high", "Telnet is on unless 'no telnet-server'.", None, "no telnet-server")
    if r.has(r"^web-management(?! ssl)") and not r.has(r"^no web-management"):
        r.add("cfg-http-server", "Plain HTTP web management", "medium", "web-management without ssl.", None, "web-management ssl; no web-management plaintext")
    for n, ln in r.grep(r"^snmp-server community \"?(\S+?)\"?( |$)"):
        name = re.search(r"community \"?([^\"\s]+)", ln).group(1)
        rw = "unrestricted" in ln
        r.add("cfg-snmp-community", "SNMP community%s" % (" with write access" if rw else ""), "critical" if rw else "high" if name.lower() in WEAK_COMMUNITIES else "medium",
              "Line %d: SNMP community." % n, [(n, ln)], "Use SNMPv3.")


REVIEWERS = {"ios": review_cisco, "nxos": review_cisco, "asa": review_cisco, "junos": review_junos, "fortigate": review_fortigate,
             "paloalto": review_paloalto, "mikrotik": review_mikrotik, "procurve": review_procurve}


# --------------------------------------------------------------------------- driver

def collect(paths: list, recursive: bool = True) -> list:
    out = []
    for p in paths:
        if os.path.isdir(p):
            for root, dirs, files in os.walk(p):
                for f in sorted(files):
                    if os.path.splitext(f)[1].lower() in EXTENSIONS:
                        out.append(os.path.join(root, f))
                if not recursive:
                    break
        elif os.path.exists(p):
            out.append(p)
        else:
            raise core.TargetError("no such file or folder: %s" % p)
    return out


def review_file(path: str, vendor: str = "") -> tuple:
    try:
        with open(path, "rb") as f:
            raw = f.read(20 * 1024 * 1024)
    except OSError as e:
        return {"file": path, "vendor": "error", "hostname": "", "version": "", "lines": 0, "issues": str(e)}, []
    text = raw.decode("utf-8", "replace").replace("\r\n", "\n")
    v = vendor or detect(text)
    if not v:
        return {"file": path, "vendor": "unknown", "hostname": "", "version": "", "lines": text.count("\n"), "issues": "not a recognised configuration"}, []
    r = Review(path, v, text)
    REVIEWERS[v](r)
    return {"file": path, "vendor": v, "hostname": r.hostname, "version": r.version, "lines": len(r.lines),
            "issues": len(r.findings)}, r.findings


async def run(args) -> int:
    report = core.Report("configaudit", __version__)
    files = collect(args.targets + (args.config or []), not args.no_recursive)
    if not files:
        raise core.TargetError("no configuration files given")
    report.targets = len(files)
    for f in files:
        row, findings = await asyncio.to_thread(review_file, f, args.vendor)
        if row["vendor"] == "unknown" and not args.all:
            continue
        report.results.append(row)
        report.findings += findings
    core.info("configaudit: %d file(s) read, %d configuration(s) reviewed" % (len(files), sum(1 for r in report.results if r["vendor"] not in ("unknown", "error"))), args.quiet)
    core.write_report(report, args, COLUMNS)
    return 0


def parser():
    p = core.base_parser("configaudit", "Offline review of switch, router and firewall configurations (Cisco IOS / IOS-XE / NX-OS / "
                         "ASA, Juniper JunOS, FortiGate, Palo Alto, MikroTik, HPE ProCurve / Aruba-OS). Files or folders as "
                         "TARGET.", __version__,
                         epilog="examples:\n  configaudit configs/\n  configaudit core-sw1.txt fw01.conf -o config.json\n"
                                "  configaudit backups/ --vendor ios")
    p.set_defaults(no_targets_ok=lambda a: bool(a.config))
    g = p.add_argument_group("configurations")
    g.add_argument("--config", action="append", metavar="FILE", help="a configuration file or folder (TARGET works too)")
    g.add_argument("--vendor", choices=sorted(REVIEWERS), help="skip detection and treat every file as this vendor")
    g.add_argument("--no-recursive", action="store_true", help="do not descend into sub-folders")
    g.add_argument("--all", action="store_true", help="also list files that are not recognised")
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
