# Recon Tool

**Author:** Ihor Maslovskyi 

## Overview

Recon Tool is a Python-based command-line utility for efficient network reconnaissance. It scans IP addresses or domain names, detects open ports, and gathers data about available services, making it an ideal tool for penetration testing and security assessments.

## Requirements

- Python 3.x
- Libraries:
  - `requests` (install via `pip install requests`)
  - Standard libraries: `socket`, `sys`, `argparse`, `json`, and `csv`

## Quick Start

1. **Prepare Target List**  
   Create a `targets.txt` file with one IP or domain per line. Example:
   ```
   192.168.1.1
   example.com
   ```

2. **Run the Tool**  
   Basic scanning example:
   ```bash
   python3 recon.py --targets targets.txt --ports 80,443 --output scan
   ```
   Advanced scanning:
   ```bash
   python3 recon.py --targets targets.txt --ports 1-1000 --workers 50 --http --tls --verbose
   ```

## Key Arguments

- `--targets`: Path to the file containing target IPs or domains.
- `--ports`: Specify ports to scan. Use a comma-separated list (`80,443`) or a range (`1-1000`).
- `--output`: Set the base name for output files (e.g., `scan.results.json` and `scan.results.csv`).
- `--workers`: Number of threads to use for faster scanning.
- `--http`: Enable HTTP probing to gather status codes, headers, and titles.
- `--tls`: Perform SSL/TLS handshakes to check for secure connections.
- `--verbose`: Increases output details during the scan.

## Features

- **Multi-Threaded TCP Scanning** for detecting open ports quickly.  
- **Banner Retrieval** for identifying services.  
- **HTTP Probing** for additional metadata like status codes.  
- **TLS Support** to verify secure connections.  
- **JSON/CSV Outputs** for easy parsing and analysis.  

## Use Cases

- Quick port scans of external or internal networks.  
- Web service identification on open ports.  
- Comprehensive security assessments with detailed outputs.  

## Reflection
This project was pretty hard for me. The labs were okay, but putting everything together into one big tool took a lot of time.

The hardest part was making the tool fast using threads (`concurrent.futures`). It kept crashing at first, and I had to fix many errors. Also, getting the HTML parsing to work without extra libraries was tricky. But now that it works, I feel like I understand network scanning much better

