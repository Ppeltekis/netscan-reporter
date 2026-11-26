#!/usr/bin/env python3
"""
NetScan Reporter - authorized network reconnaissance & PDF reporting tool.

Features
  * Host discovery (ICMP ping + TCP probes)
  * Multithreaded TCP connect port scan
  * Service / version detection (banners, HTTP headers & titles, TLS certs,
    SSH/FTP/SMTP/MySQL banners, printer PJL ID, SNMP sysDescr)
  * Device classification (printer / Windows / Linux / network device ...)
  * Rule-based findings with severity (cleartext protocols, outdated versions,
    SNMP 'public', exposed SMB/RDP, weak TLS certs ...)
  * Optional nmap -sV integration for better version detection
  * PDF report (reportlab) + JSON export

USE ONLY ON NETWORKS YOU OWN OR HAVE WRITTEN PERMISSION TO TEST.

Requirements:  pip install reportlab cryptography      (nmap optional)
Example:       python netscan.py 192.168.1.0/24 -o report.pdf
"""

import argparse
import concurrent.futures as cf
import datetime as dt
import ipaddress
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import xml.etree.ElementTree as ET

__version__ = "1.0"

# --------------------------------------------------------------------------- #
#  Configuration
# --------------------------------------------------------------------------- #

DEFAULT_PORTS = [
    21, 22, 23, 25, 53, 80, 81, 88, 110, 111, 135, 139, 143, 389, 443, 445,
    465, 515, 548, 587, 631, 636, 873, 993, 995, 1433, 1521, 1723, 2049, 3306,
    3389, 5000, 5432, 5900, 5985, 5986, 6379, 7547, 8000, 8008, 8080, 8081,
    8443, 8888, 9000, 9090, 9100, 9200, 10000, 27017,
]

DISCOVERY_PORTS = [80, 443, 22, 445, 139, 135, 3389, 9100, 631, 23, 8080, 53]

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    81: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 515: "lpd (printer)", 548: "afp", 587: "smtp-submission",
    631: "ipp (printer)", 636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 1723: "pptp", 2049: "nfs", 3306: "mysql",
    3389: "rdp", 5000: "upnp/http", 5432: "postgresql", 5900: "vnc",
    5985: "winrm", 5986: "winrm-https", 6379: "redis", 7547: "tr-069",
    8000: "http-alt", 8008: "http-alt", 8080: "http-proxy", 8081: "http-alt",
    8443: "https-alt", 8888: "http-alt", 9000: "http-alt", 9090: "http-alt",
    9100: "jetdirect (printer)", 9200: "elasticsearch", 10000: "webmin",
    27017: "mongodb",
}

HTTP_PORTS = {80, 81, 5000, 8000, 8008, 8080, 8081, 8888, 9000, 9090, 9200, 10000, 7547}
TLS_PORTS = {443, 465, 636, 993, 995, 5986, 8443, 631}
BANNER_PORTS = {21, 22, 23, 25, 110, 143, 587, 3306, 5900, 6379}

PRINTER_WORDS = ["printer", "jetdirect", "laserjet", "officejet", "deskjet",
                 "pagewide", "ricoh", "kyocera", "lexmark", "xerox", "brother",
                 "canon", "epson", "konica", "minolta", "sharp mx", "oki",
                 "bizhub", "imagerunner", "ecosys", "workcentre", "cups"]
NETDEV_WORDS = ["cisco", "mikrotik", "routeros", "juniper", "junos", "fortinet",
                "fortigate", "ubiquiti", "unifi", "edgeos", "aruba", "huawei",
                "zyxel", "netgear", "tp-link", "d-link", "hpe procurve",
                "procurve", "pfsense", "opnsense", "draytek", "sophos",
                "palo alto", "switch", "router", "firewall", "openwrt"]

# Very small "known outdated / vulnerable" table. (regex, min-safe, note)
# A match means: version found is LOWER than the listed safe version.
VERSION_RULES = [
    ("OpenSSH", r"OpenSSH[_ ](\d+\.\d+)", "9.8",
     "OpenSSH older than 9.8 (e.g. CVE-2024-6387 'regreSSHion' affects 8.5-9.7)"),
    ("Apache httpd", r"Apache/(\d+\.\d+\.\d+)", "2.4.62",
     "Apache httpd older than 2.4.62 has multiple published CVEs"),
    ("nginx", r"nginx/(\d+\.\d+\.\d+)", "1.26.0",
     "nginx older than 1.26 - check vendor advisories"),
    ("Microsoft IIS", r"Microsoft-IIS/(\d+\.\d+)", "10.0",
     "IIS older than 10.0 runs on an unsupported Windows Server version"),
    ("vsftpd", r"vsftpd (\d+\.\d+\.\d+)", "3.0.3",
     "Old vsftpd (2.3.4 contains a known backdoor)"),
    ("ProFTPD", r"ProFTPD (\d+\.\d+\.\d+)", "1.3.8",
     "ProFTPD older than 1.3.8 has published CVEs"),
    ("lighttpd", r"lighttpd/(\d+\.\d+\.\d+)", "1.4.70",
     "Old lighttpd - check advisories"),
    ("PHP", r"PHP/(\d+\.\d+\.\d+)", "8.1.0",
     "PHP older than 8.1 is end-of-life"),
    ("OpenSSL", r"OpenSSL/(\d+\.\d+\.\d+)", "3.0.0",
     "OpenSSL 1.x is end-of-life"),
    ("MySQL", r"^(5\.\d+\.\d+)", "8.0.0", "MySQL 5.x is end-of-life"),
]

SEV_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}

_print_lock = threading.Lock()


def log(msg, quiet=False):
    if not quiet:
        with _print_lock:
            print(msg, flush=True)


# --------------------------------------------------------------------------- #
#  Target parsing
# --------------------------------------------------------------------------- #

def parse_targets(spec_list):
    """Accepts: 192.168.1.10, 192.168.1.0/24, 192.168.1.10-50, hostname."""
    hosts = []
    for spec in spec_list:
        for part in spec.split(","):
            part = part.strip()
            if not part:
                continue
            if "/" in part:
                net = ipaddress.ip_network(part, strict=False)
                hosts.extend(str(h) for h in (net.hosts() if net.num_addresses > 2 else net))
            elif re.match(r"^\d+\.\d+\.\d+\.\d+-\d+$", part):
                base, end = part.rsplit("-", 1)
                start = int(base.split(".")[-1])
                prefix = ".".join(base.split(".")[:3])
                hosts.extend(f"{prefix}.{i}" for i in range(start, int(end) + 1))
            else:
                try:
                    hosts.append(socket.gethostbyname(part))
                except socket.gaierror:
                    print(f"[!] Cannot resolve {part}, skipping")
    seen, out = set(), []
    for h in hosts:
        if h not in seen:
            seen.add(h)
            out.append(h)
    return out


def parse_ports(spec):
    if not spec:
        return list(DEFAULT_PORTS)
    if spec == "all":
        return list(range(1, 65536))
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if "-" in part:
            a, b = part.split("-")
            ports.update(range(int(a), int(b) + 1))
        elif part:
            ports.add(int(part))
    return sorted(p for p in ports if 0 < p < 65536)


# --------------------------------------------------------------------------- #
#  Discovery & port scan
# --------------------------------------------------------------------------- #

def icmp_ping(host, timeout):
    if platform.system().lower() == "windows":
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), host]
    else:
        cmd = ["ping", "-c", "1", "-W", str(max(1, int(round(timeout)))), host]
    try:
        r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=timeout + 2)
        return r.returncode == 0
    except Exception:
        return False


def tcp_state(host, port, timeout):
    """Returns 'open', 'closed' (RST -> host alive) or 'filtered'."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        rc = s.connect_ex((host, port))
        if rc == 0:
            return "open"
        if rc in (111, 10061):  # ECONNREFUSED (Linux / Windows)
            return "closed"
        return "filtered"
    except Exception:
        return "filtered"
    finally:
        s.close()


def is_alive(host, timeout, use_ping=True):
    if use_ping and icmp_ping(host, timeout):
        return True
    for p in DISCOVERY_PORTS:
        if tcp_state(host, p, timeout) in ("open", "closed"):
            return True
    return False


# --------------------------------------------------------------------------- #
#  Service probes
# --------------------------------------------------------------------------- #

def _recv(sock, n=2048):
    try:
        return sock.recv(n)
    except Exception:
        return b""


def clean(b, limit=200):
    if isinstance(b, bytes):
        b = b.decode("utf-8", "replace")
    b = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", b).strip()
    b = re.sub(r"\s+", " ", b)
    return b[:limit]


def grab_banner(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            data = _recv(s)
            if port == 3306 and len(data) > 5:          # MySQL handshake
                m = re.search(rb"\x0a([0-9][\w.\-~+]+)\x00", data)
                if m:
                    return "MySQL " + m.group(1).decode(errors="replace"), m.group(1).decode()
            if port == 6379 and not data:               # Redis
                s.sendall(b"INFO server\r\n")
                data = _recv(s, 4096)
                m = re.search(rb"redis_version:([\d.]+)", data)
                if m:
                    return "Redis " + m.group(1).decode(), None
                if b"NOAUTH" in data:
                    return "Redis (auth required)", None
            if data.startswith(b"\xff"):                 # strip telnet IAC negotiation
                data = re.sub(rb"\xff[\xfb-\xfe].|\xff[\xf0-\xfa]", b"", data, flags=re.S)
                data = data.replace(b"\xff", b"")
            return clean(data), None
    except Exception:
        return "", None


def http_probe(host, port, timeout, use_tls=False):
    info = {}
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        if use_tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw, server_hostname=host)
        raw.settimeout(timeout)
        raw.sendall(f"GET / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: NetScanReporter/{__version__}\r\n"
                    f"Accept: */*\r\nConnection: close\r\n\r\n".encode())
        data = b""
        while len(data) < 65536:
            chunk = _recv(raw, 8192)
            if not chunk:
                break
            data += chunk
        raw.close()
    except Exception:
        return info
    if not data.startswith(b"HTTP/"):
        info["raw"] = clean(data, 120)
        return info
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1", "replace").split("\r\n")
    info["status"] = lines[0]
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            k = k.strip().lower()
            if k in ("server", "x-powered-by", "www-authenticate", "location"):
                info[k] = v.strip()[:150]
    m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
    if m:
        info["title"] = clean(m.group(1), 120)
    return info


def tls_cert_info(host, port, timeout):
    info = {}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as s:
                info["tls_version"] = s.version()
                der = s.getpeercert(binary_form=True)
    except Exception:
        return info
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
        info["subject"] = cert.subject.rfc4514_string()[:150]
        info["issuer"] = cert.issuer.rfc4514_string()[:150]
        na = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(tzinfo=dt.timezone.utc)
        info["not_after"] = na.strftime("%Y-%m-%d")
        info["expired"] = na < dt.datetime.now(dt.timezone.utc)
        info["self_signed"] = cert.subject == cert.issuer
        info["key_bits"] = getattr(cert.public_key(), "key_size", None)
    except Exception:
        pass
    return info


def pjl_probe(host, timeout):
    """HP PJL printer identification on port 9100 (read-only INFO ID)."""
    try:
        with socket.create_connection((host, 9100), timeout=timeout) as s:
            s.settimeout(timeout)
            s.sendall(b"\x1b%-12345X@PJL INFO ID\r\n\x1b%-12345X\r\n")
            data = _recv(s, 1024)
            txt = clean(data, 150).replace("@PJL INFO ID", "").strip(' "')
            return txt
    except Exception:
        return ""


# ---- SNMP v1 GET (sysDescr.0, sysName.0, sysObjectID) -------------------- #

def _ber_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, val):
    return bytes([tag]) + _ber_len(len(val)) + val


def _oid(oid):
    parts = [int(x) for x in oid.split(".")]
    out = bytes([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        enc = [p & 0x7F]
        p >>= 7
        while p:
            enc.insert(0, 0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(enc)
    return _tlv(0x06, out)


def _ber_parse(data, i=0):
    """Return list of (tag, value_bytes) at this level."""
    items = []
    while i < len(data):
        tag = data[i]
        i += 1
        ln = data[i]
        i += 1
        if ln & 0x80:
            nb = ln & 0x7F
            ln = int.from_bytes(data[i:i + nb], "big")
            i += nb
        items.append((tag, data[i:i + ln]))
        i += ln
    return items


def snmp_get(host, community, timeout):
    oids = ["1.3.6.1.2.1.1.1.0", "1.3.6.1.2.1.1.5.0", "1.3.6.1.2.1.1.6.0"]
    varbinds = b"".join(_tlv(0x30, _oid(o) + b"\x05\x00") for o in oids)
    pdu = _tlv(0xA0, _tlv(0x02, b"\x01\x37") + _tlv(0x02, b"\x00") +
               _tlv(0x02, b"\x00") + _tlv(0x30, varbinds))
    pkt = _tlv(0x30, _tlv(0x02, b"\x00") + _tlv(0x04, community.encode()) + pdu)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        s.sendto(pkt, (host, 161))
        data, _ = s.recvfrom(4096)
    except Exception:
        return None
    finally:
        s.close()
    try:
        msg = _ber_parse(_ber_parse(data)[0][1])
        resp = _ber_parse(msg[2][1])
        vbl = _ber_parse(resp[3][1])
        vals = []
        for _, vb in vbl:
            parts = _ber_parse(vb)
            tag, val = parts[1]
            vals.append(clean(val, 250) if tag == 0x04 else "")
        keys = ["sysDescr", "sysName", "sysLocation"]
        return {k: v for k, v in zip(keys, vals) if v}
    except Exception:
        return {}


# --------------------------------------------------------------------------- #
#  nmap integration (optional)
# --------------------------------------------------------------------------- #

def nmap_versions(hosts, ports, quiet):
    if not shutil.which("nmap"):
        log("[!] nmap not found - skipping nmap -sV", quiet)
        return {}
    log(f"[*] Running nmap -sV on {len(hosts)} host(s)...", quiet)
    cmd = ["nmap", "-sV", "-Pn", "--version-light", "-T4", "-oX", "-",
           "-p", ",".join(map(str, ports))] + hosts
    try:
        xml = subprocess.run(cmd, capture_output=True, text=True, timeout=3600).stdout
        root = ET.fromstring(xml)
    except Exception as e:
        log(f"[!] nmap failed: {e}", quiet)
        return {}
    out = {}
    for h in root.findall("host"):
        addr = h.find("address").get("addr")
        for p in h.findall("ports/port"):
            st = p.find("state")
            svc = p.find("service")
            if st is None or st.get("state") != "open" or svc is None:
                continue
            ver = " ".join(x for x in (svc.get("product"), svc.get("version"),
                                       svc.get("extrainfo")) if x)
            out.setdefault(addr, {})[int(p.get("portid"))] = {
                "name": svc.get("name"), "version": ver}
        osm = h.find("os/osmatch")
        if osm is not None:
            out.setdefault(addr, {})["os"] = osm.get("name")
    return out


# --------------------------------------------------------------------------- #
#  Analysis
# --------------------------------------------------------------------------- #

def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def check_versions(text):
    hits = []
    for name, rx, safe, note in VERSION_RULES:
        m = re.search(rx, text)
        if m and vtuple(m.group(1)) < vtuple(safe):
            hits.append((name, m.group(1), safe, note))
    return hits


def classify(host):
    blob = " ".join([host.get("hostname") or "", json.dumps(host.get("snmp") or {})] +
                    [p.get("version", "") + " " + json.dumps(p.get("details", {}))
                     for p in host["ports"]]).lower()
    ports = {p["port"] for p in host["ports"]}
    if any(w in blob for w in PRINTER_WORDS) or ports & {9100, 515} or (631 in ports and 22 not in ports):
        return "Printer / MFP"
    if any(w in blob for w in NETDEV_WORDS):
        return "Network device"
    if ports & {135, 139, 445, 3389, 5985} or "microsoft" in blob or "windows" in blob:
        return "Windows host"
    if any(w in blob for w in ["ubuntu", "debian", "centos", "red hat", "linux", "fedora", "raspbian"]):
        return "Linux / Unix host"
    if 22 in ports:
        return "Unix-like host"
    if ports & {80, 443, 8080}:
        return "Web / embedded device"
    return "Unknown"


def build_findings(host, community):
    f = []
    ip = host["ip"]

    def add(sev, title, detail, port=None):
        f.append({"severity": sev, "title": title, "detail": detail,
                  "port": port, "host": ip})

    for p in host["ports"]:
        port, ver, d = p["port"], p.get("version", ""), p.get("details", {})
        if port == 23 or p.get("service") == "telnet":
            add("High", "Telnet enabled", "Telnet transmits credentials in cleartext. Replace with SSH.", port)
        if port == 21 or p.get("service") == "ftp":
            add("Medium", "FTP service exposed", "FTP is cleartext; prefer SFTP/FTPS.", port)
        if port == 445:
            add("Medium", "SMB exposed", "Ensure SMBv1 is disabled, signing is required and patches are current.", port)
        if port == 3389:
            add("Medium", "RDP exposed", "Restrict RDP via VPN/firewall, enforce NLA and MFA.", port)
        if port == 5900:
            add("Medium", "VNC exposed", "VNC is often weakly authenticated; restrict access.", port)
        if port == 6379 and "auth required" not in ver:
            add("High", "Redis possibly unauthenticated", f"Redis answered without auth: {ver}", port)
        if port in (9200, 27017):
            add("Medium", f"{SERVICE_NAMES[port]} exposed", "Database/search service reachable; verify authentication.", port)
        if port == 9100:
            add("Low", "Raw printing (JetDirect 9100) open",
                "Allows unauthenticated print jobs and PJL commands; restrict to print servers.", port)
        if port == 7547:
            add("Medium", "TR-069 management port exposed", "CPE management interface reachable.", port)
        if port in HTTP_PORTS and d.get("www-authenticate", "").lower().startswith("basic"):
            add("Medium", "HTTP Basic auth over cleartext", "Credentials sent base64-encoded without TLS.", port)
        if port in HTTP_PORTS and d.get("title") and re.search(r"login|admin|config|setup|router|printer|web image monitor|embedded web server", d.get("title", ""), re.I):
            add("Low", "Management web interface over HTTP",
                f"'{d['title']}' served without TLS - credentials may be sniffed.", port)
        tls = d.get("tls") or {}
        if tls.get("expired"):
            add("Medium", "Expired TLS certificate", f"Certificate expired on {tls.get('not_after')}.", port)
        if tls.get("self_signed"):
            add("Low", "Self-signed TLS certificate", "Clients cannot verify server identity (MITM risk).", port)
        if tls.get("key_bits") and tls["key_bits"] < 2048 and "RSA" in tls.get("subject", "RSA"):
            add("Medium", "Weak TLS key", f"Key size {tls['key_bits']} bits.", port)
        if tls.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv3"):
            add("Medium", "Deprecated TLS protocol", f"Negotiated {tls['tls_version']}.", port)
        text = ver + " " + " ".join(str(v) for v in d.values() if isinstance(v, str))
        for name, found, safe, note in check_versions(text):
            add("High", f"Outdated {name} {found}", f"{note}. Recommended >= {safe}.", port)

    if host.get("snmp"):
        add("High" if community in ("public", "private") else "Medium",
            f"SNMP readable with community '{community}'",
            "Device info disclosed via SNMP v1/v2c. Change the community string or use SNMPv3.", 161)
        for name, found, safe, note in check_versions(host["snmp"].get("sysDescr", "")):
            add("High", f"Outdated {name} {found}", f"{note}. Recommended >= {safe}.", 161)
    return f


# --------------------------------------------------------------------------- #
#  Scan orchestration
# --------------------------------------------------------------------------- #

def probe_service(ip, port, timeout):
    entry = {"port": port, "service": SERVICE_NAMES.get(port, "unknown"),
             "version": "", "details": {}}
    if port in HTTP_PORTS:
        h = http_probe(ip, port, timeout)
        entry["details"] = h
        entry["version"] = h.get("server", "") or h.get("raw", "")
        if not h and port in (5000, 9000):
            entry["version"], _ = grab_banner(ip, port, timeout)
    elif port in TLS_PORTS:
        tls = tls_cert_info(ip, port, timeout)
        if port in (443, 8443, 631, 5986):
            h = http_probe(ip, port, timeout, use_tls=True)
            entry["details"] = h
            entry["version"] = h.get("server", "")
        entry["details"]["tls"] = tls
        if not entry["version"] and port in (465, 993, 995):
            try:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                with socket.create_connection((ip, port), timeout=timeout) as r:
                    with ctx.wrap_socket(r) as s:
                        s.settimeout(timeout)
                        entry["version"] = clean(_recv(s))
            except Exception:
                pass
    elif port == 9100:
        entry["version"] = pjl_probe(ip, timeout)
    elif port in BANNER_PORTS or port not in SERVICE_NAMES:
        entry["version"], _ = grab_banner(ip, port, timeout)
        if not entry["version"] and port not in SERVICE_NAMES:
            h = http_probe(ip, port, timeout)
            if h.get("status"):
                entry["service"] = "http"
                entry["details"] = h
                entry["version"] = h.get("server", "")
    if entry["service"] == "unknown" and entry["version"]:
        entry["service"] = guess_service(entry["version"])
    return entry


BANNER_SIGS = [(r"^SSH-", "ssh"), (r"login:|telnet", "telnet"), (r"^220.*ftp", "ftp"),
               (r"^220.*(smtp|esmtp|mail)", "smtp"), (r"^\+OK", "pop3"), (r"^\* OK", "imap"),
               (r"^RFB \d", "vnc"), (r"^MySQL", "mysql"), (r"^Redis", "redis")]


def guess_service(banner):
    for rx, name in BANNER_SIGS:
        if re.search(rx, banner, re.I):
            return name
    return "unknown"


def scan_host(ip, ports, args):
    open_ports = []
    with cf.ThreadPoolExecutor(max_workers=min(args.threads, len(ports))) as ex:
        futs = {ex.submit(tcp_state, ip, p, args.timeout): p for p in ports}
        for fu in cf.as_completed(futs):
            if fu.result() == "open":
                open_ports.append(futs[fu])
    open_ports.sort()
    host = {"ip": ip, "hostname": None, "ports": [], "snmp": None}
    try:
        host["hostname"] = socket.gethostbyaddr(ip)[0]
    except Exception:
        pass
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        host["ports"] = list(ex.map(lambda p: probe_service(ip, p, args.timeout + 1), open_ports))
    if not args.no_snmp:
        host["snmp"] = snmp_get(ip, args.community, args.timeout + 1) or None
    return host


def run_scan(args):
    targets = parse_targets(args.targets)
    ports = parse_ports(args.ports)
    started = dt.datetime.now()
    log(f"[*] {len(targets)} target(s), {len(ports)} port(s) per host", args.quiet)

    if args.no_discovery:
        live = targets
    else:
        log("[*] Host discovery...", args.quiet)
        live = []
        with cf.ThreadPoolExecutor(max_workers=min(64, max(1, len(targets)))) as ex:
            futs = {ex.submit(is_alive, t, args.timeout, not args.no_ping): t for t in targets}
            for fu in cf.as_completed(futs):
                if fu.result():
                    live.append(futs[fu])
                    log(f"    [+] {futs[fu]} is up", args.quiet)
        live.sort(key=lambda x: ipaddress.ip_address(x))
    log(f"[*] {len(live)} live host(s)", args.quiet)

    hosts = []
    for ip in live:
        log(f"[*] Scanning {ip} ...", args.quiet)
        h = scan_host(ip, ports, args)
        for p in h["ports"]:
            log(f"    {p['port']:>5}/tcp  {p['service']:<20} {p['version'][:70]}", args.quiet)
        if h["snmp"]:
            log(f"    161/udp  snmp                 {h['snmp'].get('sysDescr', '')[:70]}", args.quiet)
        hosts.append(h)

    if args.nmap and live:
        nm = nmap_versions(live, ports, args.quiet)
        for h in hosts:
            data = nm.get(h["ip"], {})
            known = {p["port"] for p in h["ports"]}
            for port, v in data.items():
                if port == "os":
                    h["os_guess"] = v
                    continue
                if port not in known:
                    h["ports"].append({"port": port, "service": v["name"] or "unknown",
                                       "version": v["version"], "details": {}})
                for p in h["ports"]:
                    if p["port"] == port and v["version"]:
                        p["nmap"] = v["version"]
                        if not p["version"]:
                            p["version"] = v["version"]
            h["ports"].sort(key=lambda p: p["port"])

    findings = []
    for h in hosts:
        h["device_type"] = classify(h)
        h["findings"] = build_findings(h, args.community)
        findings.extend(h["findings"])
    findings.sort(key=lambda x: (SEV_ORDER[x["severity"]], ipaddress.ip_address(x["host"])))

    return {
        "tool": f"NetScan Reporter {__version__}",
        "scanner_host": socket.gethostname(),
        "started": started.strftime("%Y-%m-%d %H:%M:%S"),
        "finished": dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "targets": args.targets,
        "ports_scanned": len(ports),
        "targets_count": len(targets),
        "client": args.client, "tester": args.tester,
        "hosts": hosts, "findings": findings,
    }


# --------------------------------------------------------------------------- #
#  PDF report
# --------------------------------------------------------------------------- #

def _register_font():
    """Use a Unicode TTF (Greek support) if found, else Helvetica."""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    candidates = [
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
        ("C:/Windows/Fonts/arial.ttf", "C:/Windows/Fonts/arialbd.ttf"),
        ("C:/Windows/Fonts/segoeui.ttf", "C:/Windows/Fonts/segoeuib.ttf"),
        ("/Library/Fonts/Arial.ttf", "/Library/Fonts/Arial Bold.ttf"),
        ("/System/Library/Fonts/Supplemental/Arial.ttf", "/System/Library/Fonts/Supplemental/Arial Bold.ttf"),
    ]
    for reg, bold in candidates:
        if os.path.exists(reg) and os.path.exists(bold):
            try:
                pdfmetrics.registerFont(TTFont("RptFont", reg))
                pdfmetrics.registerFont(TTFont("RptFont-Bold", bold))
                from reportlab.lib.fonts import addMapping
                addMapping("RptFont", 0, 0, "RptFont")
                addMapping("RptFont", 1, 0, "RptFont-Bold")
                return "RptFont", "RptFont-Bold"
            except Exception:
                pass
    return "Helvetica", "Helvetica-Bold"


def write_pdf(report, path):
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.platypus import (KeepTogether, PageBreak, Paragraph,
                                    SimpleDocTemplate, Spacer, Table, TableStyle)
    from xml.sax.saxutils import escape as esc

    font, bold = _register_font()
    ss = getSampleStyleSheet()
    S = {
        "title": ParagraphStyle("t", parent=ss["Title"], fontName=bold, fontSize=26, leading=32,
                                textColor=colors.HexColor("#0f2a44")),
        "sub": ParagraphStyle("s", parent=ss["Normal"], fontName=font, fontSize=13, leading=18,
                              alignment=TA_CENTER, textColor=colors.HexColor("#4a5a6a")),
        "h1": ParagraphStyle("h1", parent=ss["Heading1"], fontName=bold, fontSize=17,
                             textColor=colors.HexColor("#0f2a44"), spaceBefore=6, spaceAfter=8),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontName=bold, fontSize=13,
                             textColor=colors.HexColor("#1d4e7a"), spaceBefore=10, spaceAfter=4),
        "body": ParagraphStyle("b", parent=ss["Normal"], fontName=font, fontSize=10, leading=14),
        "cell": ParagraphStyle("c", parent=ss["Normal"], fontName=font, fontSize=8.5, leading=11),
        "cellb": ParagraphStyle("cb", parent=ss["Normal"], fontName=bold, fontSize=8.5, leading=11,
                                textColor=colors.white),
        "small": ParagraphStyle("sm", parent=ss["Normal"], fontName=font, fontSize=8,
                                textColor=colors.HexColor("#666666")),
    }
    SEV_COL = {"Critical": "#7b1fa2", "High": "#c62828", "Medium": "#ef6c00",
               "Low": "#f9a825", "Info": "#1565c0"}
    HEAD = colors.HexColor("#1d4e7a")
    ZEBRA = colors.HexColor("#f2f5f8")

    def P(t, st="cell"):
        return Paragraph(esc(str(t)) if t is not None else "", S[st])

    def table(rows, widths, sev_col=None):
        data = [[Paragraph(esc(h), S["cellb"]) for h in rows[0]]] + \
               [[c if hasattr(c, "wrap") else P(c) for c in r] for r in rows[1:]]
        if sev_col is not None:
            for i in range(1, len(data)):
                data[i][sev_col] = Paragraph(f"<font color='white'><b>{esc(rows[i][sev_col])}</b></font>", S["cell"])
        t = Table(data, colWidths=widths, repeatRows=1)
        t.hAlign = "LEFT"
        style = [("BACKGROUND", (0, 0), (-1, 0), HEAD),
                 ("VALIGN", (0, 0), (-1, -1), "TOP"),
                 ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c5cfd9")),
                 ("TOPPADDING", (0, 0), (-1, -1), 3), ("BOTTOMPADDING", (0, 0), (-1, -1), 3)]
        for i in range(1, len(data)):
            if i % 2 == 0:
                style.append(("BACKGROUND", (0, i), (-1, i), ZEBRA))
            if sev_col is not None:
                sev = rows[i][sev_col]
                style.append(("BACKGROUND", (sev_col, i), (sev_col, i), colors.HexColor(SEV_COL.get(sev, "#999"))))
                style.append(("TEXTCOLOR", (sev_col, i), (sev_col, i), colors.white))
        t.setStyle(TableStyle(style))
        return t

    def sev_cell(sev):
        return Paragraph(f"<font color='white'><b>{sev}</b></font>", S["cell"])

    def on_page(c, d):
        c.saveState()
        c.setFont(font, 8)
        c.setFillColor(colors.HexColor("#888888"))
        c.drawString(2 * cm, 1.2 * cm, "CONFIDENTIAL - Network Security Assessment")
        c.drawRightString(A4[0] - 2 * cm, 1.2 * cm, f"Page {d.page}")
        c.setStrokeColor(colors.HexColor("#1d4e7a"))
        c.setLineWidth(1.5)
        c.line(2 * cm, A4[1] - 1.3 * cm, A4[0] - 2 * cm, A4[1] - 1.3 * cm)
        c.restoreState()

    doc = SimpleDocTemplate(path, pagesize=A4, leftMargin=2 * cm, rightMargin=2 * cm,
                            topMargin=2 * cm, bottomMargin=2 * cm,
                            title="Network Security Assessment", author=report.get("tester") or "")
    W = A4[0] - 4 * cm
    story = []
    hosts, findings = report["hosts"], report["findings"]
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEV_ORDER}

    # ---- Cover
    story += [Spacer(1, 5 * cm), Paragraph("Network Security Assessment", S["title"]),
              Spacer(1, 0.4 * cm), Paragraph("Port, Service &amp; Version Discovery Report", S["sub"]),
              Spacer(1, 2 * cm)]
    meta = [["Field", "Value"],
            ["Client / Scope owner", report.get("client") or "-"],
            ["Tester", report.get("tester") or "-"],
            ["Targets", ", ".join(report["targets"])],
            ["Scan started", report["started"]], ["Scan finished", report["finished"]],
            ["Scanner host", report["scanner_host"]], ["Tool", report["tool"]]]
    story += [table(meta, [5 * cm, W - 5 * cm]), PageBreak()]

    # ---- Executive summary
    story.append(Paragraph("1. Executive Summary", S["h1"]))
    total_open = sum(len(h["ports"]) for h in hosts)
    story.append(Paragraph(
        f"The assessment covered <b>{report['targets_count']}</b> address(es) and "
        f"<b>{report['ports_scanned']}</b> TCP port(s) per host. <b>{len(hosts)}</b> live host(s) were "
        f"identified with <b>{total_open}</b> open TCP port(s) in total. "
        f"<b>{len(findings)}</b> finding(s) were raised.", S["body"]))
    story.append(Spacer(1, 8))
    sev_rows = [["Severity", "Count"]] + [[s, str(counts[s])] for s in SEV_ORDER]
    t = Table([[Paragraph(f"<b>{r[0]}</b>", S["cellb"] if i == 0 else S["cell"]),
                Paragraph(r[1], S["cellb"] if i == 0 else S["cell"])] for i, r in enumerate(sev_rows)],
              colWidths=[4 * cm, 2.5 * cm])
    st = [("BACKGROUND", (0, 0), (-1, 0), HEAD), ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#c5cfd9"))]
    for i, s in enumerate(SEV_ORDER, start=1):
        st += [("BACKGROUND", (0, i), (0, i), colors.HexColor(SEV_COL[s])),
               ("TEXTCOLOR", (0, i), (0, i), colors.white)]
    t.setStyle(TableStyle(st))
    t.hAlign = "LEFT"
    story.append(t)

    types = {}
    for h in hosts:
        types[h["device_type"]] = types.get(h["device_type"], 0) + 1
    if types:
        story.append(Paragraph("Device inventory by type", S["h2"]))
        story.append(table([["Device type", "Hosts"]] + [[k, str(v)] for k, v in sorted(types.items())],
                           [8 * cm, 3 * cm]))

    # ---- Host overview
    story.append(Paragraph("2. Host Overview", S["h1"]))
    rows = [["IP address", "Hostname", "Type", "Open ports", "Findings"]]
    for h in hosts:
        rows.append([h["ip"], h.get("hostname") or "-", h["device_type"],
                     ", ".join(str(p["port"]) for p in h["ports"]) or "-", str(len(h["findings"]))])
    story.append(table(rows, [2.8 * cm, 4 * cm, 3.4 * cm, 4.6 * cm, W - 14.8 * cm]))

    # ---- Findings
    story.append(PageBreak())
    story.append(Paragraph("3. Findings", S["h1"]))
    if findings:
        rows = [["Severity", "Host", "Port", "Finding", "Details / Recommendation"]]
        for f in findings:
            rows.append([f["severity"], f["host"], str(f["port"] or "-"), f["title"], f["detail"]])
        story.append(table(rows, [2.0 * cm, 2.6 * cm, 1.2 * cm, 4.2 * cm, W - 10.0 * cm], sev_col=0))
    else:
        story.append(Paragraph("No findings were raised by the automated rules.", S["body"]))

    # ---- Host details
    story.append(PageBreak())
    story.append(Paragraph("4. Host Details", S["h1"]))
    for h in hosts:
        block = [Paragraph(f"{esc(h['ip'])}  —  {esc(h.get('hostname') or 'no reverse DNS')}", S["h2"]),
                 Paragraph(f"<b>Device type:</b> {esc(h['device_type'])}"
                           + (f" &nbsp; <b>OS guess (nmap):</b> {esc(h['os_guess'])}" if h.get("os_guess") else ""),
                           S["body"])]
        if h.get("snmp"):
            for k, v in h["snmp"].items():
                block.append(Paragraph(f"<b>SNMP {k}:</b> {esc(v)}", S["body"]))
        block.append(Spacer(1, 4))
        if h["ports"]:
            rows = [["Port", "Service", "Version / Banner", "Extra"]]
            for p in h["ports"]:
                d = p.get("details", {})
                extra = []
                if d.get("title"):
                    extra.append(f"Title: {d['title']}")
                if d.get("x-powered-by"):
                    extra.append(f"Powered-by: {d['x-powered-by']}")
                tls = d.get("tls") or {}
                if tls.get("tls_version"):
                    extra.append(f"{tls['tls_version']}; cert CN: {tls.get('subject', '?')}; "
                                 f"expires {tls.get('not_after', '?')}")
                if p.get("nmap") and p["nmap"] != p["version"]:
                    extra.append(f"nmap: {p['nmap']}")
                rows.append([f"{p['port']}/tcp", p["service"], p["version"] or "-",
                             Paragraph("<br/>".join(esc(e) for e in extra) or "-", S["cell"])])
            block.append(table(rows, [1.9 * cm, 2.9 * cm, 5.8 * cm, W - 10.6 * cm]))
        else:
            block.append(Paragraph("No open TCP ports in the scanned range.", S["body"]))
        story.append(KeepTogether(block[:3]))
        story += block[3:]
        story.append(Spacer(1, 10))

    # ---- Methodology
    story.append(PageBreak())
    story.append(Paragraph("5. Methodology &amp; Limitations", S["h1"]))
    for txt in [
        "Host discovery used ICMP echo and TCP connect probes to common ports. Hosts that block both may be missed.",
        "Ports were tested with full TCP connect() scans. UDP was only tested for SNMP (161/udp).",
        "Versions were identified from service banners, HTTP Server/X-Powered-By headers, page titles, "
        "TLS certificates, HP PJL INFO ID (printers) and SNMP sysDescr. Banners can be altered or hidden, "
        "so versions should be confirmed manually.",
        "Outdated-version checks use a small built-in rule table and are indicative only. "
        "Correlate with vendor advisories / CVE databases (NVD) before reporting.",
        "This scan was non-destructive: no exploitation, credential guessing or configuration changes were attempted.",
        "Testing must only be performed with written authorization from the network owner.",
    ]:
        story.append(Paragraph("• " + txt, S["body"]))
        story.append(Spacer(1, 3))

    doc.build(story, onFirstPage=lambda c, d: None, onLaterPages=on_page)


# --------------------------------------------------------------------------- #
#  CLI
# --------------------------------------------------------------------------- #

def main():
    ap = argparse.ArgumentParser(
        description="NetScan Reporter - authorized network scan with PDF report",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Examples:\n"
               "  python netscan.py 192.168.1.0/24\n"
               "  python netscan.py 10.0.0.1-50 -p 1-1024 --nmap -o lab.pdf\n"
               "  python netscan.py 192.168.1.20 --client 'ACME' --tester 'Me' --json out.json\n")
    ap.add_argument("targets", nargs="+", help="IP, CIDR (192.168.1.0/24), range (10.0.0.1-50) or hostname")
    ap.add_argument("-p", "--ports", help="ports: '22,80,443', '1-1024' or 'all' (default: common ports)")
    ap.add_argument("-o", "--output", default=None, help="PDF report path (default: netscan_<date>.pdf)")
    ap.add_argument("--json", help="also save raw results as JSON")
    ap.add_argument("-t", "--timeout", type=float, default=1.0, help="socket timeout seconds (default 1.0)")
    ap.add_argument("--threads", type=int, default=100, help="threads per host for port scan (default 100)")
    ap.add_argument("--community", default="public", help="SNMP community to test (default 'public')")
    ap.add_argument("--no-snmp", action="store_true", help="skip SNMP query")
    ap.add_argument("--no-ping", action="store_true", help="skip ICMP ping in discovery")
    ap.add_argument("--no-discovery", action="store_true", help="treat all targets as live")
    ap.add_argument("--nmap", action="store_true", help="enrich results with nmap -sV (if installed)")
    ap.add_argument("--client", default="", help="client / scope owner name for the report")
    ap.add_argument("--tester", default="", help="tester name for the report")
    ap.add_argument("-y", "--yes", action="store_true", help="confirm you are authorized (skip prompt)")
    ap.add_argument("-q", "--quiet", action="store_true")
    ap.add_argument("--version", action="version", version=__version__)
    args = ap.parse_args()

    if not args.yes:
        ans = input("Do you have written authorization to scan these targets? [y/N] ").strip().lower()
        if ans not in ("y", "yes", "ν", "ναι"):
            print("Aborted.")
            sys.exit(1)

    report = run_scan(args)
    out = args.output or f"netscan_{dt.datetime.now():%Y%m%d_%H%M}.pdf"
    write_pdf(report, out)
    log(f"[+] PDF report written to {out}", args.quiet)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(report, fh, indent=2, ensure_ascii=False, default=str)
        log(f"[+] JSON written to {args.json}", args.quiet)
    log(f"[+] {len(report['hosts'])} host(s), {len(report['findings'])} finding(s)", args.quiet)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Interrupted")
        sys.exit(130)
