#!/usr/bin/env python3
# Student Name: Ihor Maslovskyi
# Student ID: c00325691

import socket
import sys
import argparse
import concurrent.futures
import json
import csv
import time
import ssl
import requests
import os
import hashlib
from datetime import datetime

# setup arguments here using argparse
# this handles all the flags like --ports and --targets
def parse_arguments():
    parser = argparse.ArgumentParser(description="Recon Tool - Assignment 2")
    
    # required args
    parser.add_argument("--targets", required=True, help="Path to file with targets")
    parser.add_argument("--ports", required=True, help="Ports list (e.g. 80,443,1000-2000)")
    
    # optional settings
    parser.add_argument("--workers", type=int, default=20, help="Concurrent workers (default 20)")
    parser.add_argument("--timeout", type=float, default=3.0, help="Connection timeout in seconds")
    parser.add_argument("--output", default="results", help="Prefix for output files")
    
    # robustness features 
    parser.add_argument("--retry", type=int, default=1, help="Number of retries for failed connections")
    parser.add_argument("--delay", type=float, default=0.0, help="Rate limit: delay in seconds between requests")
    parser.add_argument("--resume", action="store_true", help="Resume from previous scan if file exists")
    
    # features flags
    parser.add_argument("--http", action="store_true", help="Probe HTTP/S services")
    parser.add_argument("--tls", action="store_true", help="Analyze TLS certificates")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose logging")

    return parser.parse_args()

# simple helper to turn string like "80,443" into a list of numbers
def get_port_list(port_str):
    ports = set()
    parts = port_str.split(",")
    for p in parts:
        p = p.strip()
        if "-" in p:
            # handle ranges like 1000-2000
            try:
                start, end = p.split("-")
                ports.update(range(int(start), int(end) + 1))
            except:
                print(f"Warning: could not parse range {p}")
        else:
            try:
                ports.add(int(p))
            except:
                pass
    return sorted(list(ports))

# main function to check if port is open
# i added retry logic and delay here for the robustness points
def check_port(ip, port, timeout, retries, delay):
    # rate limiting 
    if delay > 0:
        time.sleep(delay)
        
    s = None
    # loop for retries if connection fails
    for attempt in range(retries + 1):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(timeout)
            s.connect((ip, int(port)))
            s.close()
            return True, None
        except socket.timeout:
            # if it times out, wait a bit and try again
            if attempt < retries:
                time.sleep(0.5) # simple backoff
                continue
            return False, "timeout"
        except ConnectionRefusedError:
            return False, "refused"
        except Exception as e:
            if attempt < retries:
                time.sleep(0.5)
                continue
            return False, str(e)
        finally:
            if s: s.close()
    return False, "failed"

# try to get banner from service by sending some data
def get_banner(ip, port, timeout):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, int(port)))
        # send generic request to trigger response
        s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = s.recv(1024).decode('utf-8', errors='ignore')
        s.close()
        return banner.strip()
    except:
        return None

# deep analysis of http service
# checks for headers, title, cms, waf, etc.
def check_http(ip, port, use_ssl, timeout):
    protocol = "https" if use_ssl else "http"
    url = f"{protocol}://{ip}:{port}/"
    
    info = {}
    fingerprints = []
    
    try:
        # verify=False because self-signed certs are common in labs
        r = requests.get(url, timeout=timeout, verify=False, allow_redirects=True)
        
        info['status_code'] = r.status_code
        info['server'] = r.headers.get('Server', 'unknown')
        info['final_url'] = r.url
        info['title'] = "N/A"
        
        # 1. Title Extraction
        # finding title tag in html text
        if "<title>" in r.text:
            try:
                start = r.text.find("<title>") + 7
                end = r.text.find("</title>")
                info['title'] = r.text[start:end].strip()[:100]
            except: pass

        # 2. Meta Description
        # manual parsing of meta tag
        if 'name="description"' in r.text:
            try:
                desc_index = r.text.find('name="description"')
                content_start = r.text.find('content="', desc_index)
                if content_start != -1:
                    content_start += 9
                    content_end = r.text.find('"', content_start)
                    info['meta_description'] = r.text[content_start:content_end][:150]
            except: pass

        # 3. Cookies
        if r.cookies:
            info['cookies'] = [f"{c.name}" for c in r.cookies]
            
        # 4. Body Sample (Req: first 4KiB)
        info['body_sample'] = r.text[:4096]

        # 5. WAF Detection (Req: Simple WAF detection via headers)
        # checking for common waf names in headers
        headers_str = str(r.headers).lower()
        if "cloudflare" in headers_str: fingerprints.append("WAF:Cloudflare")
        if "sucuri" in headers_str: fingerprints.append("WAF:Sucuri")
        if "mod_security" in headers_str: fingerprints.append("WAF:ModSecurity")

        # 6. HTTP Methods 
        # checking if PUT or DELETE is allowed
        try:
            r_opt = requests.options(url, timeout=timeout, verify=False)
            if 'Allow' in r_opt.headers:
                methods = r_opt.headers['Allow']
                info['allowed_methods'] = methods
                if "PUT" in methods or "DELETE" in methods:
                    fingerprints.append("UnsafeMethods:PUT/DELETE")
        except: pass

        # 7. Favicon Hash 
        # manual database of hashes i found
        KNOWN_HASHES = {
            "e916a44eb407856b3b0d241065634563": "WordPress", 
            "2576921204245970966": "ApacheGeneric", # example int hash
        }
        try:
            r_fav = requests.get(f"{protocol}://{ip}:{port}/favicon.ico", timeout=timeout, verify=False)
            if r_fav.status_code == 200:
                md5_hash = hashlib.md5(r_fav.content).hexdigest()
                info['favicon_md5'] = md5_hash
                if md5_hash in KNOWN_HASHES:
                    fingerprints.append(f"FaviconMatch:{KNOWN_HASHES[md5_hash]}")
        except: pass

        # 8. CMS Heuristics
        # checking headers and files for clues
        if "Apache" in info['server']: fingerprints.append("Server:Apache")
        if "nginx" in info['server']: fingerprints.append("Server:Nginx")
        if "X-Powered-By" in r.headers: fingerprints.append(f"PoweredBy:{r.headers['X-Powered-By']}")
        
        # Wordpress specific file check
        try:
            if requests.get(f"{protocol}://{ip}:{port}/wp-login.php", timeout=timeout, verify=False).status_code == 200:
                fingerprints.append("CMS:WordPress")
        except: pass

        info['fingerprints'] = fingerprints

    except Exception as e:
        info['error'] = str(e)
        
    return info

# TLS Analysis + Weak Params Detection
def check_tls(ip, port, timeout):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    
    try:
        # connect and wrap socket with ssl
        with socket.create_connection((ip, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=ip) as ssock:
                cert = ssock.getpeercert(binary_form=False)
                cipher = ssock.cipher()
                version = ssock.version()
                
                subject_cn = "unknown"
                not_after = "unknown"
                is_expired = False
                weak_params = []

                # Protocol Version Check (looking for old tls versions)
                if version in ["TLSv1", "TLSv1.1", "SSLv2", "SSLv3"]:
                    weak_params.append(f"WeakProtocol:{version}")

                if cert:
                    # extract info from cert dictionary
                    subject = dict(x[0] for x in cert['subject'])
                    subject_cn = subject.get('commonName', 'unknown')
                    not_after = cert.get('notAfter', 'unknown')
                    
                    # check expiry date
                    try:
                        expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
                        if expiry < datetime.now():
                            is_expired = True
                            weak_params.append("CertExpired")
                    except: pass
                
                return {
                    "subject_cn": subject_cn,
                    "valid_until": not_after,
                    "expired": is_expired,
                    "protocol": version,
                    "cipher": cipher[0] if cipher else "unknown",
                    "weak_params": weak_params
                }

    except Exception as e:
        return {"error": str(e)}

# thread worker function
def scan_target(target, ports, args):
    if args.verbose: print(f"[*] Scanning {target}...")
    
    results = {}
    results[target] = {"ports": {}}
    
    # using threadpoolexecutor for concurrency
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as executor:
        # map future to port
        future_to_port = {
            executor.submit(check_port, target, p, args.timeout, args.retry, args.delay): p 
            for p in ports
        }
        
        for future in concurrent.futures.as_completed(future_to_port):
            p = future_to_port[future]
            is_open, reason = future.result()
            
            if is_open:
                if args.verbose: print(f"  [+] {target}:{p} OPEN")
                
                port_data = {
                    "status": "open",
                    "banner": get_banner(target, p, args.timeout)
                }
                
                # Check commonly used ports for http/tls
                is_http = p in [80, 8080, 443, 8000, 8443] or args.http
                is_tls = p in [443, 8443] or args.tls
                
                if is_http:
                    use_ssl = (p == 443 or p == 8443)
                    port_data["http"] = check_http(target, p, use_ssl, args.timeout)
                
                if is_tls:
                    port_data["tls"] = check_tls(target, p, args.timeout)
                    
                results[target]["ports"][p] = port_data
    
    return results

def main():
    args = parse_arguments()
    print("--- Recon Tool v1.0 ---")
    print(f"Target File: {args.targets}")
    print(f"Ports: {args.ports}")
    print(f"Workers: {args.workers} | Timeout: {args.timeout}s | Retry: {args.retry}")
    
    try:
        with open(args.targets, 'r') as f:
            target_list = [line.strip() for line in f if line.strip()]
    except:
        print("Error: Could not read targets file.")
        sys.exit(1)

    parsed_ports = get_port_list(args.ports)
    print(f"Total ports to scan per host: {len(parsed_ports)}")
    
    # Resume Logic
    # checks if file exists and loads it so we don't rescan
    final_results = {"meta": {"start": str(datetime.now())}, "targets": {}}
    scanned_hosts = []
    json_path = f"{args.output}.results.json"
    
    if args.resume and os.path.exists(json_path):
        print("[!] Resuming from existing results...")
        try:
            with open(json_path, 'r') as f:
                data = json.load(f)
                final_results = data
                if "targets" in final_results:
                    scanned_hosts = list(final_results["targets"].keys())
                print(f"[!] Skipping {len(scanned_hosts)} hosts.")
        except:
            print("[!] Error reading resume file. Starting fresh.")

    # Main Loop
    for t in target_list:
        if t in scanned_hosts:
            continue
            
        scan_data = scan_target(t, parsed_ports, args)
        final_results["targets"].update(scan_data)
        
        # Save incrementally in case it crashes
        with open(json_path, 'w') as f:
            json.dump(final_results, f, indent=2)

    # Generate CSV Summary at the end
    print(f"[*] Generating CSV report: {args.output}.results.csv")
    csv_rows = []
    
    for host, data in final_results["targets"].items():
        if "ports" not in data: continue
        for p, details in data["ports"].items():
            row = {
                "host": host, "port": p, "open": "true",
                "banner": details.get("banner", ""),
                "http_status": "", "title": "", "server_header": "",
                "cert_subject_cn": "", "cert_notAfter": "", "weak_tls": "",
                "fingerprint_tags": ""
            }
            
            # fill http columns
            if "http" in details:
                h = details["http"]
                row["http_status"] = h.get("status_code", "")
                row["title"] = h.get("title", "")
                row["server_header"] = h.get("server", "")
                
                fps = h.get("fingerprints", [])
                if "meta_description" in h: fps.append("MetaDesc")
                row["fingerprint_tags"] = ";".join(fps)
                
            # fill tls columns
            if "tls" in details:
                t = details["tls"]
                row["cert_subject_cn"] = t.get("subject_cn", "")
                row["cert_notAfter"] = t.get("valid_until", "")
                weak = t.get("weak_params", [])
                if weak: row["weak_tls"] = str(weak)

            csv_rows.append(row)
            
    with open(f"{args.output}.results.csv", 'w', newline='', encoding='utf-8') as f:
        cols = ["host", "port", "open", "http_status", "title", "server_header", 
                "cert_subject_cn", "cert_notAfter", "banner", "fingerprint_tags", "weak_tls"]
        writer = csv.DictWriter(f, fieldnames=cols)
        writer.writeheader()
        writer.writerows(csv_rows)

    print("[!] Scan Complete.")

if __name__ == "__main__":
    main()
