import socket
import argparse
import json
import requests
from urllib.parse import urljoin
from colorama import Fore, init

init(autoreset=True)

# ---------- PORT SCANNER ----------
def scan_port(ip, port):
    try:
        s = socket.socket()
        s.settimeout(1)
        s.connect((ip, port))
        try:
            banner = s.recv(1024).decode().strip()
        except:
            banner = "No banner"
        s.close()
        return True, banner
    except:
        return False, None

# ---------- SQL INJECTION TEST ----------
def test_sqli(url):
    payload = "' OR '1'='1"
    try:
        r = requests.get(url + payload, timeout=3)
        errors = ["sql", "mysql", "syntax", "ora-"]
        for e in errors:
            if e in r.text.lower():
                return True
    except:
        return False
    return False

# ---------- XSS TEST ----------
def test_xss(url):
    payload = "<script>alert(1)</script>"
    try:
        r = requests.get(url + payload, timeout=3)
        if payload in r.text:
            return True
    except:
        return False
    return False

# ---------- SENSITIVE FILE CHECK ----------
def check_sensitive_files(base_url):
    files = ["robots.txt", ".git/", ".env", "config.php"]
    found = []
    for f in files:
        url = urljoin(base_url, f)
        try:
            r = requests.get(url, timeout=3)
            if r.status_code == 200:
                found.append(url)
        except:
            pass
    return found

# ---------- REPORT GENERATOR ----------
def generate_report(results, filename="report.md"):
    with open(filename, "w") as f:
        f.write(f"# VulnScan Report\n\n")
        f.write(f"**Target:** {results['target']}\n\n")

        f.write("## Open Ports\n")
        if results["open_ports"]:
            for item in results["open_ports"]:
                f.write(f"- Port {item['port']} - {item['banner']} (Severity: Medium)\n")
        else:
            f.write("- No open ports found\n")

        f.write("\n## Web Vulnerabilities\n")
        if "web" in results and results["web"]:
            if results["web"].get("sqli"):
                f.write("- [CRITICAL] SQL Injection detected\n")
            if results["web"].get("xss"):
                f.write("- [HIGH] Cross-Site Scripting detected\n")
            if results["web"].get("sensitive_files"):
                for file in results["web"]["sensitive_files"]:
                    f.write(f"- [MEDIUM] Sensitive file exposed: {file}\n")
        else:
            f.write("- No web vulnerabilities found\n")

    print(f"\n{Fore.YELLOW}[+] Markdown report saved as {filename}")

# ---------- MAIN ----------
def main():
    parser = argparse.ArgumentParser(description="Vulnerability Scanner with Reporting")
    parser.add_argument("-u", "--host", required=True, help="Target host/IP")
    parser.add_argument("-p", "--ports", help="Comma-separated ports e.g. 21,22,80")
    parser.add_argument("-w", "--web", help="Target web URL for vulnerability tests (e.g. http://site.com/page?id=1)")
    parser.add_argument("-r", "--report", help="Save report (Markdown)", default="report.md")
    args = parser.parse_args()

    results = {"target": args.host, "open_ports": [], "web": {}}

    #SCANNING PART
    if args.ports:
        print(f"\n{Fore.CYAN}[*] Scanning ports on {args.host}...\n")
        ports = [int(p.strip()) for p in args.ports.split(",")]
        for port in ports:
            open_flag, banner = scan_port(args.host, port)
            if open_flag:
                print(f"{Fore.GREEN}[+] Port {port} OPEN --> {banner}")
                results["open_ports"].append({"port": port, "banner": banner})
            else:
                print(f"{Fore.RED}[-] Port {port} CLOSED")

    #WEB-TEST PART
    if args.web:
        print(f"\n{Fore.CYAN}[*] Running web vulnerability checks on {args.web}\n")
        web_results = {}

        if test_sqli(args.web):
            print(f"{Fore.RED}[CRITICAL] SQL Injection detected!")
            web_results["sqli"] = True
        else:
            print(f"{Fore.GREEN}[OK] No SQLi detected")

        if test_xss(args.web):
            print(f"{Fore.RED}[HIGH] XSS vulnerability detected!")
            web_results["xss"] = True
        else:
            print(f"{Fore.GREEN}[OK] No XSS detected")

        sensitive = check_sensitive_files(args.web)
        if sensitive:
            print(f"{Fore.YELLOW}[WARNING] Sensitive files found: {sensitive}")
            web_results["sensitive_files"] = sensitive
        else:
            print(f"{Fore.GREEN}[OK] No sensitive files exposed")

        results["web"] = web_results

    #Report Part
    generate_report(results, args.report)

if __name__ == "__main__":
    main()
