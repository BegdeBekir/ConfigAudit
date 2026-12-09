import json

import pytest

from configaudit import cli

IOS_WEAK = """!
version 15.2
service timestamps debug datetime msec
hostname CORE-SW1
!
enable password Cisco123
username admin privilege 15 password 7 0822455D0A16
username netops secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0
!
snmp-server community public RO
snmp-server community wr1te RW
!
ip http server
ip source-route
!
interface GigabitEthernet0/1
 description uplink
!
access-list 101 permit ip any any
!
line con 0
 password 7 02050D480809
line vty 0 4
 exec-timeout 0 0
 password 7 1511021F0725
 transport input telnet ssh
!
end
"""

IOS_HARDENED = """!
version 17.3
service password-encryption
hostname EDGE-RTR1
!
aaa new-model
aaa authentication login default group tacacs+ local
enable secret 9 $9$nhEmQVczB7dqsO$X.HsgL6x1il0RxkOSSvyQYwucySCt7qFm4v7pqCxkKM
username break-glass privilege 15 secret 9 $9$WnArItcQHW/uuE$x5WTLFMgBjYSp6bdJgqbxGsONsTRNmBxkHwwmmfdq/k
!
no cdp run
no ip http server
ip http secure-server
ip ssh version 2
!
snmp-server group MON v3 priv
logging host 10.10.0.20
ntp server 10.10.0.1
!
line vty 0 4
 access-class MGMT in
 exec-timeout 10 0
 transport input ssh
!
end
"""

ASA = """: Saved
:
ASA Version 9.8(4)
!
hostname FW-EDGE
enable password 8Ry2YjIyt7RRXU24 encrypted
!
access-list OUTSIDE_IN extended permit ip any any
telnet 0.0.0.0 0.0.0.0 inside
ssh 0.0.0.0 0.0.0.0 outside
http 10.10.0.0 255.255.255.0 inside
snmp-server host inside 10.10.0.20 community public version 2c
: end
"""

JUNOS = """## Last commit: 2024-02-01 10:00:00 UTC by admin
version 20.4R3;
system {
    host-name SRX-BRANCH;
    root-authentication {
        encrypted-password "$1$abcdefgh$1234567890abcdefghijk."; ## SECRET-DATA
    }
    services {
        ssh;
        telnet;
        web-management {
            http {
                interface ge-0/0/0.0;
            }
        }
    }
    radius-server {
        10.10.0.5 secret "$9$Hk5FCtu1hyKMX0BIRhreW8"; ## SECRET-DATA
    }
}
snmp {
    community public {
        authorization read-only;
    }
}
"""

FORTI = """#config-version=FGT60F-7.0.12-FW-build0523-230612:opmode=0:vdom=0:user=admin
#conf_file_ver=1234
config system global
    set hostname "FGT-HQ"
    set admintimeout 480
end
config system interface
    edit "wan1"
        set ip 203.0.113.10 255.255.255.0
        set allowaccess ping https ssh http telnet
    next
    edit "internal"
        set allowaccess ping https ssh
    next
end
config system admin
    edit "admin"
        set accprofile "super_admin"
        set password ENC SH2abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdef
    next
end
config firewall policy
    edit 1
        set name "temp-any"
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set schedule "always"
        set service "ALL"
    next
    edit 2
        set srcintf "internal"
        set dstintf "wan1"
        set srcaddr "all"
        set dstaddr "all"
        set action accept
        set service "HTTPS"
    next
end
"""

PANOS = """<?xml version="1.0"?>
<config version="10.1.0" urldb="paloaltonetworks">
  <mgt-config><users><entry name="admin"><phash>*</phash></entry></users></mgt-config>
  <devices><entry name="localhost.localdomain">
    <deviceconfig><system><hostname>PA-DC</hostname><service><disable-telnet>no</disable-telnet><disable-http>yes</disable-http></service></system></deviceconfig>
    <vsys><entry name="vsys1"><rulebase><security><rules>
      <entry name="allow-all"><to><member>any</member></to><from><member>any</member></from>
        <source><member>any</member></source><destination><member>any</member></destination>
        <application><member>any</member></application><service><member>any</member></service><action>allow</action></entry>
      <entry name="web"><to><member>untrust</member></to><from><member>trust</member></from>
        <source><member>any</member></source><destination><member>any</member></destination>
        <application><member>web-browsing</member></application><service><member>application-default</member></service><action>allow</action></entry>
    </rules></security></rulebase></entry></vsys>
  </entry></devices>
</config>
"""

MIKROTIK = """# jan/02/2024 10:00:00 by RouterOS 6.49.10
# software id = ABCD-1234
/interface bridge
add name=bridge
/ip service
set telnet disabled=yes
set ftp disabled=yes
set www address=10.10.0.0/24
set api disabled=yes
/system identity
set name=MT-BRANCH
"""

PROCURVE = """; J9625A Configuration Editor; Created on release #KA.16.04.0008
hostname "ACCESS-SW3"
snmp-server community "public" unrestricted
vlan 1
   name "DEFAULT_VLAN"
   exit
"""


def write(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return str(p)


def review(tmp_path, name, text):
    row, findings = cli.review_file(write(tmp_path, name, text))
    return row, {f.check: f for f in findings}


@pytest.mark.parametrize("text,vendor", [(IOS_WEAK, "ios"), (ASA, "asa"), (JUNOS, "junos"), (FORTI, "fortigate"), (PANOS, "paloalto"),
                                         (MIKROTIK, "mikrotik"), (PROCURVE, "procurve"), ("feature telnet\nhostname N9K\n", "nxos"),
                                         ("just some notes\n", "")])
def test_detect(text, vendor):
    assert cli.detect(text) == vendor


def test_ios_weak(tmp_path):
    row, f = review(tmp_path, "core.txt", IOS_WEAK)
    assert row["hostname"] == "CORE-SW1" and row["version"] == "15.2" and row["vendor"] == "ios"
    assert f["cfg-cleartext-password"].severity == "high"
    assert f["cfg-type7-password"].severity == "high" and f["cfg-type7-password"].evidence["lines"] == [7, 22, 25]
    assert f["cfg-type5-hash"].severity == "medium"
    assert f["cfg-telnet"].severity == "high" and f["cfg-vty-no-acl"].severity == "medium"
    assert f["cfg-http-server"].severity == "medium" and f["cfg-no-aaa"].severity == "medium"
    assert f["cfg-no-session-timeout"].severity == "low" and "cfg-legacy-service" in f
    assert f["cfg-any-any-rule"].severity == "medium"
    snmp = [x for x in cli.review_file(write(tmp_path, "c2.txt", IOS_WEAK))[1] if x.check == "cfg-snmp-community"]
    assert sorted(x.severity for x in snmp) == ["critical", "high"]


def test_no_secret_is_printed(tmp_path):
    _, findings = cli.review_file(write(tmp_path, "core.txt", IOS_WEAK))
    blob = json.dumps([f.__dict__ for f in findings])
    for secret in ("Cisco123", "0822455D0A16", "wr1te", "$1$mERr"):
        assert secret not in blob


def test_ios_hardened_is_clean(tmp_path):
    row, f = review(tmp_path, "edge.txt", IOS_HARDENED)
    assert row["hostname"] == "EDGE-RTR1"
    assert set(f) == set(), set(f)


def test_asa(tmp_path):
    row, f = review(tmp_path, "fw.txt", ASA)
    assert row["vendor"] == "asa" and row["hostname"] == "FW-EDGE" and row["version"] == "9.8(4)"
    checks = [x for x in cli.review_file(write(tmp_path, "fw2.txt", ASA))[1]]
    titles = " ".join(x.title for x in checks)
    assert "TELNET management allowed from any address" in titles and "SSH management allowed from any address" in titles
    assert "HTTP management" not in titles                       # http is restricted to 10.10.0.0/24
    assert f["cfg-any-any-rule"].severity == "high" and "cfg-snmp-community" in f


def test_junos(tmp_path):
    row, f = review(tmp_path, "srx.conf", JUNOS)
    assert row["hostname"] == "SRX-BRANCH" and row["version"] == "20.4R3"
    assert f["cfg-reversible-secret"].severity == "high" and f["cfg-type5-hash"].severity == "medium"
    assert f["cfg-telnet"].severity == "high" and f["cfg-http-server"].severity == "medium"
    assert f["cfg-snmp-community"].severity == "high" and "cfg-root-ssh" in f and "cfg-no-remote-logging" in f


def test_fortigate(tmp_path):
    row, findings = cli.review_file(write(tmp_path, "fgt.conf", FORTI))
    f = {x.check: x for x in findings}
    assert row["hostname"] == "FGT-HQ" and row["vendor"] == "fortigate"
    assert "wan1" in f["cfg-telnet"].title and "wan1" in f["cfg-http-server"].title
    assert f["cfg-mgmt-any"].severity == "medium" and f["cfg-no-session-timeout"].severity == "low"
    anyany = [x for x in findings if x.check == "cfg-any-any-rule"]
    assert len(anyany) == 1 and "1" in anyany[0].title         # policy 2 only allows HTTPS


def test_paloalto(tmp_path):
    row, findings = cli.review_file(write(tmp_path, "pa.xml", PANOS))
    f = {x.check: x for x in findings}
    assert row["hostname"] == "PA-DC"
    assert f["cfg-telnet"].severity == "high" and "cfg-http-server" not in f
    anyany = [x for x in findings if x.check == "cfg-any-any-rule"]
    assert len(anyany) == 1 and "allow-all" in anyany[0].title
    assert "cfg-mgmt-any" in f


def test_mikrotik(tmp_path):
    row, findings = cli.review_file(write(tmp_path, "mt.rsc", MIKROTIK))
    titles = {x.title for x in findings}
    assert row["hostname"] == "MT-BRANCH" and row["version"] == "6.49.10"
    assert titles == {"RouterOS www service enabled"}


def test_procurve(tmp_path):
    row, f = review(tmp_path, "sw3.cfg", PROCURVE)
    assert row["hostname"] == "ACCESS-SW3" and f["cfg-snmp-community"].severity == "critical" and "cfg-telnet" in f


def test_folder_and_json(tmp_path):
    d = tmp_path / "configs"
    d.mkdir()
    (d / "core.txt").write_text(IOS_WEAK)
    (d / "notes.txt").write_text("hello\n")
    (d / "sub").mkdir()
    (d / "sub" / "fw.conf").write_text(FORTI)
    out = tmp_path / "cfg.json"
    assert cli.main([str(d), "-o", str(out), "-q"]) == 0
    r = json.loads(out.read_text())
    assert sorted(x["vendor"] for x in r["results"]) == ["fortigate", "ios"]
    assert r["summary"]["critical"] >= 1


def test_vendor_override_and_unknown(tmp_path):
    p = write(tmp_path, "x.txt", "hostname R1\nline vty 0 4\n transport input telnet\n")
    row, f = cli.review_file(p, "ios")
    assert row["vendor"] == "ios" and "cfg-telnet" in {x.check for x in f}
    row, f = cli.review_file(write(tmp_path, "n.txt", "nothing here\n"))
    assert row["vendor"] == "unknown" and f == []


def test_missing_path(tmp_path):
    with pytest.raises(SystemExit):
        cli.main([str(tmp_path / "nope"), "-q"])
