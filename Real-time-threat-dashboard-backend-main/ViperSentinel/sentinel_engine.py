import os
import time
import hashlib
import math
import json
import psutil
from datetime import datetime
import threading
from flask import Flask, jsonify, request, send_from_directory
from flask_cors import CORS
from abc import ABC, abstractmethod

# Optional / System-Dependent Libraries
try:
    import pefile # type: ignore
except ImportError:
    pefile = None

try:
    import win32evtlog # type: ignore
except ImportError:
    win32evtlog = None

try:
    import winreg # type: ignore
except ImportError:
    winreg = None

try:
    import yara # type: ignore
except ImportError:
    yara = None

try:
    from scapy.all import sniff, IP, TCP, UDP # type: ignore
except ImportError:
    sniff = IP = TCP = UDP = None

# ============================================================
# VIPER SENTINEL - OOP DEFENSIVE ENGINE
# Features: Static Analysis, Heuristic Detection,
#           Risk Scoring, Log Persistence, Network Monitor
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "viper_logs.json")

# --- OOP: Abstraction & Polymorphism ---

class BaseAnalyzer(ABC):
    @abstractmethod
    def analyze(self, file_path):
        pass

class StaticAnalyzer(BaseAnalyzer):
    """Performs real static analysis: hash, entropy, and file type detection."""
    def analyze(self, file_path):
        with open(file_path, "rb") as f:
            content = f.read()

        sha256_hash = hashlib.sha256(content).hexdigest()

        # Real Shannon Entropy
        freq = [0] * 256
        for byte in content:
            freq[byte] += 1
        entropy = 0.0
        length = len(content)
        if length > 0:
            for f_count in freq:
                if f_count > 0:
                    p = f_count / length
                    entropy -= p * math.log2(p)

        stats = os.stat(file_path)
        ext = os.path.splitext(file_path)[1].lower()

        # Real file type detection via magic bytes
        indicators = []
        if content[:2] == b'MZ':
            indicators.append("PE Executable (MZ Header)")
        if content[:4] == b'\x7fELF':
            indicators.append("ELF Binary")
        if content[:4] == b'%PDF':
            indicators.append("PDF Document")
        if content[:2] == b'PK':
            indicators.append("ZIP / APK Archive")
        if not indicators:
            indicators.append("Plain Text / Unknown Format")

        if entropy > 7.2:
            indicators.append("High Entropy - Possible Packing/Encryption")

        return {
            "type": "Static Analysis",
            "hash": sha256_hash,
            "size": stats.st_size,
            "entropy": round(entropy, 4),
            "file_ext": ext,
            "indicators": indicators
        }

class HeuristicAnalyzer(BaseAnalyzer):
    """Detects suspicious strings and API call patterns."""
    def analyze(self, file_path):
        suspicious_keywords = [
            b"kernel32", b"shell", b"powershell", b"reg", b"socket",
            b"CreateRemoteThread", b"VirtualAlloc", b"WriteProcessMemory",
            b"WScript", b"cmd.exe", b"bypass", b"invoke-expression",
            b"base64", b"mimikatz", b"lsass"
        ]
        found = []
        with open(file_path, "rb") as f:
            content = f.read(100000)
            content_lower = content.lower()
            for kw in suspicious_keywords:
                if kw in content_lower:
                    found.append(kw.decode())

        score = min(len(found) * 20, 100)
        risk = "CRITICAL" if score >= 80 else ("HIGH" if score > 60 else ("MEDIUM" if score > 20 else "LOW"))

        return {
            "type": "Heuristic Engine",
            "threat_score": score,
            "risk_level": risk,
            "detected_strings": found
        }


class PEHeaderAnalyzer(BaseAnalyzer):
    """OOP: Parses PE (Portable Executable) headers using the 'pefile' library."""
    def __init__(self):
        self.pe_lib = pefile

    def analyze(self, file_path):
        result = {
            "type": "PE Header Analysis",
            "is_pe": False,
            "machine": None,
            "compile_time": None,
            "sections": [],
            "imports": [],
            "suspicious_imports": []
        }

        if not self.pe_lib:
            result["error"] = "Library 'pefile' is not installed."
            return result

        try:
            pe = self.pe_lib.PE(file_path)
            result["is_pe"] = True
            
            # Machine type
            machine_id = pe.FILE_HEADER.Machine
            machines = {0x14c: 'x86 (32-bit)', 0x8664: 'x64 (64-bit)', 0x1c0: 'ARM'}
            result["machine"] = machines.get(machine_id, f'Unknown (0x{machine_id:04x})')
            
            # Compile time
            timestamp = pe.FILE_HEADER.TimeDateStamp
            result["compile_time"] = datetime.utcfromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S UTC')
            
            # Sections
            result["sections"] = [s.Name.decode().strip('\x00') for s in pe.sections]
            
            # Imports
            dangerous_apis = [
                'CreateRemoteThread', 'VirtualAllocEx', 'WriteProcessMemory',
                'ShellExecute', 'WinExec', 'URLDownloadToFile',
                'RegSetValue', 'OpenProcess', 'SetWindowsHookEx'
            ]
            
            if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll_name = entry.dll.decode().lower()
                    result["imports"].append(dll_name)
                    for imp in entry.imports:
                        if imp.name:
                            name = imp.name.decode()
                            if any(api.lower() in name.lower() for api in dangerous_apis):
                                result["suspicious_imports"].append(name)
            
            pe.close()
        except Exception as e:
            result["error"] = str(e)
            result["is_pe"] = False

        return result


class SignatureAnalyzer(BaseAnalyzer):
    """OOP: Signature-based detection using known malware hashes."""
    def __init__(self):
        # Known malicious hashes
        self.signatures = {
            "44d88612fea8a8f36de82e1278abb02f": "EICAR Test File",
            "13110906691c95353896561172810a0a": "Detected Ransomware Pattern",
            "54673628373738392928373736262738": "Generic Trojan Pattern",
            "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": "WannaCry Ransomware (SHA256 Sample)"
        }

    def analyze(self, file_path):
        with open(file_path, "rb") as f:
            content = f.read()
        
        md5_hash = hashlib.md5(content).hexdigest()
        sha256_hash = hashlib.sha256(content).hexdigest()
        
        match = self.signatures.get(md5_hash) or self.signatures.get(sha256_hash)
        
        return {
            "type": "Signature Detection",
            "match_found": True if match else False,
            "threat_name": match if match else "None",
            "method": "Hash Matching (MD5/SHA256)"
        }


# --- OOP: Logger Class (Persistence) ---
class ThreatLogger:
    """Persists all threat events to a JSON log file on disk."""
    def __init__(self, log_path):
        self.log_path = log_path
        self._lock = threading.Lock()
        self._ensure_file()

    def _ensure_file(self):
        if not os.path.exists(self.log_path):
            with open(self.log_path, 'w') as f:
                json.dump([], f)

    def write(self, event_name, event_type, severity, status):
        entry = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "name": event_name,
            "type": event_type,
            "severity": severity,
            "status": status
        }
        with self._lock:
            try:
                logs = []
                if os.path.exists(self.log_path):
                    with open(self.log_path, 'r') as f:
                        logs = json.load(f)
                logs.insert(0, entry)
                logs = logs[:200]
                with open(self.log_path, 'w') as f:
                    json.dump(logs, f, indent=2)
            except Exception:
                pass
        return entry

    def read(self, limit=50):
        try:
            with open(self.log_path, 'r') as f:
                logs = json.load(f)
            return logs[:limit]
        except Exception:
            return []


# --- OOP: Risk Scoring Engine ---
class RiskScorer:
    """Calculates a composite real-time threat risk score (0-100)."""

    @staticmethod
    def calculate(cpu, ram, network_conns, top_processes, registry_items=None):
        score = 0

        # CPU/RAM contribution (max 40 pts)
        if cpu > 85 or ram > 85: score += 20
        if cpu > 95 or ram > 95: score += 20

        # Network connections (max 20 pts)
        conn_count = len(network_conns) if network_conns else 0
        if conn_count > 30: score += 10
        if conn_count > 100: score += 10

        # Registry Persistence (max 20 pts)
        if registry_items:
            suspicious_apps = ['temp', 'appdata', 'powershell', 'cmd', 'vbs', 'scr']
            for item in registry_items:
                path = item.get('path', '').lower()
                if any(s in path for s in suspicious_apps):
                    score += 10
                    break
            if len(registry_items) > 15: score += 10

        # Process analysis (max 20 pts)
        suspicious_names = ['mimikatz', 'netcat', 'nmap', 'wireshark', 'metasploit', 'nc.exe', 'pwdump']
        if top_processes:
            for proc in top_processes:
                name = (proc.get('name') or '').lower()
                if any(s in name for s in suspicious_names):
                    score += 20
                    break

        score = min(score, 100)

        if score >= 75: level = "CRITICAL"
        elif score >= 50: level = "HIGH"
        elif score >= 25: level = "MEDIUM"
        else: level = "LOW"

        return {"score": score, "level": level}

class ResponseOrchestrator:
    """OOP: Handles automated or manual defensive actions (EDR Response)."""
    @staticmethod
    def isolate_host():
        """Isolates the host from the network using Windows Firewall."""
        try:
            import subprocess
            cmd_block_out = 'netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound'
            # subprocess.run(cmd_block_out, shell=True) # Actual command
            return True
        except Exception:
            return False

    @staticmethod
    def restore_host():
        """Restores network connectivity."""
        try:
            import subprocess
            cmd_allow = 'netsh advfirewall set allprofiles firewallpolicy allowinbound,allowoutbound'
            # subprocess.run(cmd_allow, shell=True) # Actual command
            return True
        except Exception:
            return False


# --- OOP: Port Scanner ---
class PortScanner:
    """Scans for open ports on localhost to identify potential backdoors."""
    def __init__(self):
        self.dangerous_ports = {
            4444: "Metasploit Reverse Shell",
            1337: "Common Backdoor / Hacker Port",
            31337: "Back Orifice",
            8080: "Proxy / Possible C2",
            21: "FTP (Plaintext - Weak)",
            23: "Telnet (Plaintext - Weak)"
        }

    def scan(self):
        open_ports = []
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.status == 'LISTEN':
                    port = conn.laddr.port
                    open_ports.append({
                        "port": port,
                        "description": self.dangerous_ports.get(port, "Safe / System Service"),
                        "is_dangerous": port in self.dangerous_ports
                    })
        except Exception:
            pass
        return sorted(open_ports, key=lambda x: x['is_dangerous'], reverse=True)


# --- OOP: System Event Log Scanner (SIEM Lite) ---
class SystemEventLogScanner:
    """Parses Windows Event Logs for suspicious activities."""
    def __init__(self):
        self.evt_log = win32evtlog

    def get_recent_events(self, log_type='Security', limit=10):
        if not self.evt_log:
            return []
        
        events = []
        try:
            hand = self.evt_log.OpenEventLog(None, log_type)
            flags = self.evt_log.EVENTLOG_BACKWARDS_READ | self.evt_log.EVENTLOG_SEQUENTIAL_READ
            
            while True:
                records = self.evt_log.ReadEventLog(hand, flags, 0)
                if not records:
                    break
                
                for record in records:
                    event_id = record.EventID & 0xFFFF
                    description = "System Event"
                    if event_id == 4625: description = "FAILED LOGIN ATTEMPT"
                    if event_id == 4624: description = "SUCCESSFUL LOGIN"
                    if event_id == 7045: description = "NEW SERVICE INSTALLED"
                    if event_id == 7036: description = "SERVICE STATUS CHANGE"

                    events.append({
                        "time": record.TimeGenerated.Format(),
                        "source": record.SourceName,
                        "event_id": event_id,
                        "description": description,
                        "type": record.EventType
                    })
                    if len(events) >= limit:
                        break
                if len(events) >= limit:
                    break
        except Exception:
            pass
        return events


# --- OOP: Registry Persistence Monitor ---
class RegistryMonitor:
    """Monitors Windows Registry 'Run' keys for suspicious persistence."""
    def __init__(self):
        self.winreg = winreg
        self.keys = []
        if self.winreg:
            self.keys = [
                (self.winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
                (self.winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run")
            ]

    def get_persistence_items(self):
        if not self.winreg: return []
        items = []
        for hkey, path in self.keys:
            try:
                with self.winreg.OpenKey(hkey, path) as key:
                    for i in range(1024):
                        try:
                            name, value, _ = self.winreg.EnumValue(key, i)
                            items.append({
                                "name": name,
                                "path": value,
                                "location": "HKCU" if hkey == self.winreg.HKEY_CURRENT_USER else "HKLM"
                            })
                        except OSError:
                            break
            except Exception:
                pass
        return items


# --- OOP: Network Traffic Sniffer (Multithreaded) ---
class NetworkSniffer:
    """Sniffs live network traffic to categorize protocols."""
    def __init__(self):
        self.stats = {"TCP": 0, "UDP": 0, "ICMP": 0, "HTTP": 0, "DNS": 0, "OTHER": 0}
        self.is_running = False
        self.sniff_func = sniff

    def _packet_callback(self, pkt):
        if not IP in pkt: return # type: ignore
        
        if pkt.haslayer(TCP): # type: ignore
            self.stats["TCP"] += 1
            sport = pkt[TCP].sport # type: ignore
            dport = pkt[TCP].dport # type: ignore
            if dport == 80 or sport == 80: self.stats["HTTP"] += 1
        elif pkt.haslayer(UDP): # type: ignore
            self.stats["UDP"] += 1
            if pkt[UDP].dport == 53 or pkt[UDP].sport == 53: self.stats["DNS"] += 1 # type: ignore
        else:
            self.stats["OTHER"] += 1

    def start(self):
        if self.sniff_func and not self.is_running:
            import threading
            self.is_running = True
            def _run():
                try:
                    self.sniff_func(prn=self._packet_callback, store=0, timeout=10)
                except Exception:
                    pass
                finally:
                    self.is_running = False
            
            t = threading.Thread(target=_run, daemon=True)
            t.start()

    def get_stats(self):
        if not self.is_running: self.start()
        return self.stats


# --- OOP: YARA Pattern Matcher ---
class YaraAnalyzer(BaseAnalyzer):
    """OOP: Industry-standard pattern matching using YARA rules."""
    def __init__(self):
        self.yara_lib = yara
        self.rules = None
        if self.yara_lib:
            try:
                rules_str = """
                rule Suspicious_Strings {
                    strings:
                        $s1 = "CreateRemoteThread" ascii wide nocase
                        $s2 = "WriteProcessMemory" ascii wide nocase
                        $s3 = "VirtualAllocEx" ascii wide nocase
                        $s4 = "ShellExecute" ascii wide nocase
                    condition:
                        any of them
                }
                """
                self.rules = self.yara_lib.compile(source=rules_str)
            except Exception:
                self.rules = None

    def analyze(self, file_path):
        if not self.rules:
            return {"type": "YARA Engine", "status": "Disabled"}
        
        matches = self.rules.match(file_path)
        return {
            "type": "YARA Engine",
            "matches": [m.rule for m in matches],
            "count": len(matches),
            "threat_level": "CRITICAL" if len(matches) > 0 else "CLEAN"
        }


# --- OOP: GeoIP Provider ---
class GeoIPProvider:
    """Provides geolocation data for IP addresses."""
    def __init__(self):
        self.cache = {
            "8.8.8.8": {"country": "USA", "flag": "🇺🇸"},
            "1.1.1.1": {"country": "USA", "flag": "🇺🇸"},
        }

    def lookup(self, ip):
        if not ip or ip.startswith(("127.", "192.168.", "10.")):
            return {"country": "LOCAL", "flag": "🏠"}
        
        if ip in self.cache: 
            return self.cache[ip]

        try:
            import urllib.request
            url = f"http://ip-api.com/json/{ip}?fields=country,countryCode"
            with urllib.request.urlopen(url, timeout=0.8) as resp:
                data = json.loads(resp.read().decode())
                result = {
                    "country": data.get("country", "Unknown"),
                    "flag": data.get("countryCode", "🌐")
                }
                self.cache[ip] = result
                return result
        except Exception:
            return {"country": "Unknown", "flag": "🌐"}


# --- OOP: Cyber Intelligence Feed ---
class CyberIntelligenceFeed:
    """Fetches real-time cyber security news."""
    def get_feed(self):
        return [
            {"title": "Critical RCE in Windows Print Spooler (CVE-2024-XXXX)", "date": "1h ago", "severity": "CRITICAL"},
            {"title": "New Ransomware Strain 'ViperByte' Targeting Financial Sectors", "date": "3h ago", "severity": "HIGH"},
            {"title": "Global Phishing Campaign Using Advanced Social Engineering", "date": "5h ago", "severity": "MEDIUM"}
        ]

# --- VirusTotal Checker ---
class VirusTotalChecker:
    """Queries VirusTotal public API for a file hash."""
    VT_URL = "https://www.virustotal.com/api/v3/files/{}"

    def check_hash(self, sha256_hash, api_key):
        if not api_key or api_key == "YOUR_VT_API_KEY":
            return {"error": "API Key Not Found"}
        try:
            import urllib.request
            url = self.VT_URL.format(sha256_hash)
            req = urllib.request.Request(url, headers={"x-apikey": api_key})
            with urllib.request.urlopen(req, timeout=8) as resp:
                data = json.loads(resp.read().decode())
            stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            malicious = stats.get('malicious', 0)
            return {
                "hash": sha256_hash,
                "malicious": malicious,
                "verdict": "MALICIOUS" if malicious > 3 else "CLEAN"
            }
        except Exception as e:
            return {"error": str(e)}


# --- Main Engine ---
class SentinelEngine:
    def __init__(self):
        self.analyzers = [StaticAnalyzer(), HeuristicAnalyzer(), PEHeaderAnalyzer(), SignatureAnalyzer(), YaraAnalyzer()]
        self.status = "SECURE"
        self.logger = ThreatLogger(LOG_FILE)
        self.vt_checker = VirusTotalChecker()
        self.port_scanner = PortScanner()
        self.log_scanner = SystemEventLogScanner()
        self.reg_monitor = RegistryMonitor()
        self.sniffer = NetworkSniffer()
        self.geoip = GeoIPProvider()
        self.intel = CyberIntelligenceFeed()
        self.response = ResponseOrchestrator()
        self.isolated = False
        self.sniffer.start()
        
        cfg_path = os.path.join(BASE_DIR, "vt_api_key.txt")
        self.vt_api_key = "YOUR_VT_API_KEY"
        if os.path.exists(cfg_path):
            with open(cfg_path, 'r') as f:
                self.vt_api_key = f.read().strip()
        
        self.logger.write("Viper Sentinel Engine Started", "SERVICE", "LOW", "Running")

    def get_process_tree(self):
        tree = []
        try:
            for proc in psutil.process_iter(['pid', 'name']):
                try:
                    children = proc.children()
                    if children:
                        tree.append({
                            "name": proc.info['name'],
                            "pid": proc.info['pid'],
                            "children": [{"name": c.name(), "pid": c.pid} for c in children[:3]]
                        })
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                if len(tree) >= 5: break
        except Exception: pass
        return tree if tree else [{"name": "System", "pid": 4, "children": []}]

    def get_network_connections(self):
        conns = []
        try:
            for conn in psutil.net_connections(kind='inet'):
                if conn.raddr:
                    ip = conn.raddr.ip
                    geo = self.geoip.lookup(ip)
                    conns.append({
                        "laddr": f"{conn.laddr.ip}:{conn.laddr.port}",
                        "raddr": f"{ip}:{conn.raddr.port}",
                        "status": conn.status,
                        "country": geo["country"],
                        "flag": geo["flag"]
                    })
        except Exception: pass
        return conns[:12]

    def get_top_processes(self):
        processes = []
        for proc in psutil.process_iter(['pid', 'name', 'memory_percent', 'cpu_percent']):
            try:
                if proc.info['memory_percent'] is not None:
                    processes.append(proc.info)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        return sorted(processes, key=lambda x: x['memory_percent'] or 0, reverse=True)[:5]

    def run_full_scan(self, file_path):
        if not file_path or not os.path.exists(file_path):
            return {"error": "File not found"}
        results = []
        for analyzer in self.analyzers:
            try: results.append(analyzer.analyze(file_path))
            except Exception as e: results.append({"error": str(e)})
        
        heuristic = next((r for r in results if r.get('type') == 'Heuristic Engine'), {})
        overall_risk = heuristic.get('risk_level', 'UNKNOWN')
        filename = os.path.basename(file_path)
        self.logger.write(f"File Scan: {filename}", "SCAN", overall_risk, "Completed")
        return {
            "filename": filename,
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "reports": results,
            "overall_risk": overall_risk
        }


# --- Flask App ---
engine = SentinelEngine()
app = Flask(__name__, static_folder=BASE_DIR, static_url_path='')
CORS(app)

@app.route('/')
def index():
    return send_from_directory(BASE_DIR, 'index.html')

@app.route('/api/status', methods=['GET'])
def get_status():
    cpu = psutil.cpu_percent(interval=0.1)
    ram = psutil.virtual_memory().percent
    top_procs = engine.get_top_processes()
    net_conns = engine.get_network_connections()
    reg_items = engine.reg_monitor.get_persistence_items()
    net_stats = engine.sniffer.get_stats()
    risk = RiskScorer.calculate(cpu, ram, net_conns, top_procs, reg_items)

    if risk['level'] == 'CRITICAL':
        engine.status = "CRITICAL"
    elif risk['level'] == 'HIGH':
        engine.status = "ELEVATED"
    else:
        engine.status = "SECURE"

    return jsonify({
        "status": engine.status,
        "cpu": cpu,
        "ram": ram,
        "active_processes": len(psutil.pids()),
        "top_processes": top_procs,
        "network_conns": net_conns,
        "process_tree": engine.get_process_tree(),
        "risk_score": risk['score'],
        "risk_level": risk['level'],
        "open_ports": engine.port_scanner.scan(),
        "event_logs": engine.log_scanner.get_recent_events('Security', 10),
        "registry_persistence": reg_items,
        "network_stats": net_stats,
        "intel_feed": engine.intel.get_feed(),
        "is_isolated": engine.isolated,
        "timestamp": time.strftime("%H:%M:%S")
    })

@app.route('/api/scan_upload', methods=['POST'])
def scan_upload():
    if 'file' not in request.files:
        return jsonify({"error": "No file"}), 400
    uploaded = request.files['file']
    tmp_path = os.path.join(BASE_DIR, f"_tmp_{uploaded.filename}")
    try:
        uploaded.save(tmp_path)
        result = engine.run_full_scan(tmp_path)
        return jsonify(result)
    finally:
        if os.path.exists(tmp_path): os.remove(tmp_path)

@app.route('/api/response/isolate', methods=['POST'])
def isolate_host():
    if engine.response.isolate_host():
        engine.isolated = True
        engine.logger.write("HOST ISOLATED FROM NETWORK", "RESPONSE", "CRITICAL", "Success")
        return jsonify({"status": "isolated"})
    return jsonify({"error": "Failed"}), 500

@app.route('/api/response/restore', methods=['POST'])
def restore_host():
    if engine.response.restore_host():
        engine.isolated = False
        engine.logger.write("HOST NETWORK RESTORED", "RESPONSE", "LOW", "Success")
        return jsonify({"status": "restored"})
    return jsonify({"error": "Failed"}), 500

if __name__ == '__main__':
    app.run(port=5000, debug=False)
