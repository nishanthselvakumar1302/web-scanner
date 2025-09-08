# WEB_SCANNER

web_scanner is a simple Python-based vulnerability scanner that performs port scanning, basic web vulnerability checks (SQL Injection, XSS), and sensitive file exposure detection. It generates a Markdown report summarizing the findings.

## Features

- **Port Scanning:** Checks if specified ports are open and attempts to grab service banners.
- **SQL Injection Test:** Detects basic SQL injection vulnerabilities.
- **XSS Test:** Checks for reflected Cross-Site Scripting vulnerabilities.
- **Sensitive File Check:** Looks for exposed files like `robots.txt`, `.git/`, `.env`, and `config.php`.
- **Markdown Reporting:** Generates a report of the scan results.

## Requirements

- Python 3.x
- [requests](https://pypi.org/project/requests/)
- [colorama](https://pypi.org/project/colorama/)

Install dependencies with:

```sh
pip install requests colorama
```

## Usage

```sh
python scanner.py -u <target_host> [-p <ports>] [-w <web_url>] [-r <report_file>]
```

### Arguments

- `-u`, `--host` (required): Target host or IP address for scanning.
- `-p`, `--ports`: Comma-separated list of ports to scan (e.g., 21,22,80).
- `-w`, `--web`: Target web URL for vulnerability tests (e.g., http://site.com/page?id=1).
- `-r`, `--report`: Output Markdown report filename (default: report.md).

### Examples

Scan ports 80 and 443 on a host:
```sh
python scanner.py -u 192.168.1.1 -p 80,443
```

Run web vulnerability checks:
```sh
python scanner.py -u example.com -w "http://example.com/page?id=1"
```

Full scan with report:
```sh
python scanner.py -u example.com -p 21,22,80,443 -w "http://example.com/page?id=1" -r my_report.md
```

## Output

- Results are printed to the console.
- A Markdown report is generated (default: `report.md`).

## Disclaimer

This tool is for educational and authorized testing purposes only. Do not use it on systems you do not own or have explicit
