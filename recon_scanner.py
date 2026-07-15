#!/usr/bin/env python3
"""
Recon Scanner – Advanced Network Reconnaissance and Port Analysis Tool
Author: Security Research Team
Version: 1.0.0
"""

import socket
import threading
import time
import sys
from datetime import datetime
import argparse
import ipaddress
import queue

class ReconScanner:
    """Main class for network reconnaissance and port scanning"""
    
    def __init__(self, target, start_port=1, end_port=1024, max_threads=30):
        """
        Initialize the scanner with target and port range
        
        Args:
            target: IP address or domain name
            start_port: Starting port number
            end_port: Ending port number
            max_threads: Maximum number of concurrent threads
        """
        self.target = target
        self.start_port = start_port
        self.end_port = end_port
        self.max_threads = max_threads
        self.open_ports = []
        self.scan_results = {}
        self.start_time = None
        self.end_time = None
        
        # Common port to service mapping
        self.service_map = {
            20: 'FTP-DATA',
            21: 'FTP',
            22: 'SSH',
            23: 'TELNET',
            25: 'SMTP',
            53: 'DNS',
            67: 'DHCP',
            68: 'DHCP',
            69: 'TFTP',
            80: 'HTTP',
            110: 'POP3',
            111: 'RPCBIND',
            123: 'NTP',
            135: 'MSRPC',
            137: 'NETBIOS-NS',
            138: 'NETBIOS-DGM',
            139: 'NETBIOS-SSN',
            143: 'IMAP',
            161: 'SNMP',
            162: 'SNMPTRAP',
            389: 'LDAP',
            443: 'HTTPS',
            445: 'SMB',
            465: 'SMTP-SSL',
            514: 'SYSLOG',
            543: 'KERBEROS',
            587: 'SMTP',
            631: 'IPP',
            636: 'LDAPS',
            873: 'RSYNC',
            990: 'FTPS',
            993: 'IMAPS',
            995: 'POP3S',
            1433: 'MSSQL',
            1521: 'ORACLE-DB',
            1723: 'PPTP',
            3000: 'GRAFANA',
            3306: 'MYSQL',
            3389: 'RDP',
            5432: 'POSTGRESQL',
            5900: 'VNC',
            6379: 'REDIS',
            8080: 'HTTP-ALT',
            8443: 'HTTPS-ALT',
            27017: 'MONGODB'
        }
        
        # Security warnings for dangerous services
        self.security_warnings = {
            21: "⚠ WARNING: FTP uses unencrypted file transfer (cleartext credentials)",
            23: "⚠ WARNING: Telnet uses unencrypted remote access (cleartext credentials)",
            69: "⚠ WARNING: TFTP uses unencrypted file transfer (no authentication)",
            80: "⚠ WARNING: HTTP uses unencrypted communication (consider HTTPS)",
            111: "⚠ WARNING: RPC may expose internal services",
            137: "⚠ WARNING: NetBIOS may expose Windows network information",
            445: "⚠ WARNING: SMB may expose file shares to attacks",
            161: "⚠ WARNING: SNMP may expose system configuration (use v3 with encryption)",
            3306: "⚠ WARNING: MySQL default port (ensure strong passwords)",
            3389: "⚠ WARNING: RDP exposed to internet (use VPN and MFA)",
            5900: "⚠ WARNING: VNC may expose remote desktop (use SSH tunneling)",
            6379: "⚠ WARNING: Redis exposed without authentication",
            27017: "⚠ WARNING: MongoDB exposed without authentication"
        }

    def resolve_hostname(self, target):
        """
        Resolve domain name to IP address and perform reverse lookup
        
        Returns:
            tuple: (ip_address, hostname)
        """
        try:
            # Forward lookup - get IP address
            ip_address = socket.gethostbyname(target)
            
            # Reverse lookup - get hostname
            try:
                hostname, alias_list, ip_list = socket.gethostbyaddr(ip_address)
            except socket.herror:
                hostname = "Reverse lookup failed"
            
            return ip_address, hostname
        except socket.gaierror:
            print(f"❌ Error: Could not resolve hostname '{target}'")
            sys.exit(1)

    def grab_banner(self, ip_address, port, timeout=3):
        """
        Attempt to grab the banner/service information from an open port
        
        Args:
            ip_address: Target IP address
            port: Target port number
            timeout: Connection timeout in seconds
        
        Returns:
            str: Banner information or error message
        """
        try:
            # Create socket connection
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((ip_address, port))
            
            # Different protocols send different probes
            if port == 21:  # FTP
                sock.send(b"HELP\r\n")
            elif port == 22:  # SSH
                # SSH banner is sent automatically
                pass
            elif port in [25, 465, 587]:  # SMTP
                sock.send(b"EHLO test\r\n")
            elif port == 80:  # HTTP
                sock.send(b"HEAD / HTTP/1.1\r\nHost: " + ip_address.encode() + b"\r\n\r\n")
            elif port == 443:  # HTTPS
                # SSL/TLS handshake needed, just return default
                return "SSL/TLS Service (banner requires SSL/TLS handshake)"
            elif port in [1433, 3306, 5432, 6379, 27017]:  # Database services
                return f"Database Service (port {port})"
            elif port in [161, 162]:  # SNMP
                return "SNMP Service"
            else:
                sock.send(b"\n")
            
            # Receive banner
            banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
            sock.close()
            
            # Clean up banner
            if banner:
                # Remove common junk characters
                banner = banner.replace('\r', '').replace('\n', ' ')
                # Limit banner length for readability
                if len(banner) > 200:
                    banner = banner[:197] + "..."
                return banner
            else:
                return "No banner received"
                
        except socket.timeout:
            return "Banner timeout"
        except socket.error as e:
            return f"Error: {str(e)}"
        except Exception as e:
            return f"Error: {str(e)}"

    def scan_port(self, ip_address, port):
        """
        Scan a single port to check if it's open
        
        Args:
            ip_address: Target IP address
            port: Port number to scan
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5)  # Half second timeout for speed
            
            # Try to connect
            result = sock.connect_ex((ip_address, port))
            
            if result == 0:
                # Port is open
                service = self.service_map.get(port, "UNKNOWN")
                banner = self.grab_banner(ip_address, port)
                
                # Store results
                self.open_ports.append(port)
                self.scan_results[port] = {
                    'status': 'OPEN',
                    'service': service,
                    'banner': banner,
                    'warning': self.security_warnings.get(port, None)
                }
                
            sock.close()
        except Exception:
            pass

    def worker_thread(self, ip_address, port_queue, lock):
        """
        Worker thread to scan ports from the queue
        
        Args:
            ip_address: Target IP address
            port_queue: Queue of ports to scan
            lock: Thread lock for safe output
        """
        while not port_queue.empty():
            try:
                port = port_queue.get_nowait()
                self.scan_port(ip_address, port)
                port_queue.task_done()
            except queue.Empty:
                break
            except Exception as e:
                print(f"Error scanning port: {e}")
                continue

    def run_scan(self):
        """
        Execute the port scan with multithreading
        """
        print(f"🔍 Starting Recon Scanner")
        print(f"🎯 Target: {self.target}")
        print(f"📡 Port range: {self.start_port} - {self.end_port}")
        print("-" * 60)
        
        # Resolve hostname
        print("🌐 Resolving target...")
        ip_address, hostname = self.resolve_hostname(self.target)
        print(f"   ✅ IP Address: {ip_address}")
        print(f"   ✅ Hostname: {hostname}")
        print("-" * 60)
        
        # Start scanning timer
        self.start_time = time.time()
        
        # Create port queue
        port_queue = queue.Queue()
        for port in range(self.start_port, self.end_port + 1):
            port_queue.put(port)
        
        # Create and start threads
        threads = []
        lock = threading.Lock()
        
        print(f"🚀 Scanning ports with {self.max_threads} threads...")
        print("   (This may take a few moments)")
        
        for _ in range(self.max_threads):
            thread = threading.Thread(
                target=self.worker_thread,
                args=(ip_address, port_queue, lock)
            )
            thread.start()
            threads.append(thread)
        
        # Wait for all threads to complete
        for thread in threads:
            thread.join()
        
        # End scan timer
        self.end_time = time.time()
        
        # Display results
        self.display_results(ip_address, hostname)
        
        # Generate report
        self.generate_report(ip_address, hostname)

    def display_results(self, ip_address, hostname):
        """
        Display scan results in a formatted manner
        
        Args:
            ip_address: Target IP address
            hostname: Resolved hostname
        """
        print("\n" + "=" * 60)
        print("📊 SCAN RESULTS")
        print("=" * 60)
        print(f"Target: {self.target}")
        print(f"IP Address: {ip_address}")
        print(f"Hostname: {hostname}")
        print(f"Date/Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print("-" * 60)
        
        if not self.open_ports:
            print("❌ No open ports found in the specified range")
        else:
            print(f"✅ Found {len(self.open_ports)} open port(s):")
            print("-" * 60)
            
            for port in sorted(self.open_ports):
                result = self.scan_results[port]
                service = result['service']
                banner = result['banner']
                warning = result['warning']
                
                # Format output
                output = f"  {port:>5} → {result['status']} → {service}"
                if banner and banner != "No banner received":
                    output += f" → {banner}"
                
                # Print with appropriate color/indicators
                if warning:
                    print(f"  ⚠ {port:>5} → {result['status']} → {service}")
                    print(f"     🔔 {warning}")
                    if banner:
                        print(f"     📋 Banner: {banner}")
                else:
                    print(output)
                print()
        
        # Scan time
        scan_time = self.end_time - self.start_time
        print("-" * 60)
        print(f"⏱ Scan completed in {scan_time:.2f} seconds")
        print("=" * 60)

    def generate_report(self, ip_address, hostname):
        """
        Generate a detailed security assessment report
        
        Args:
            ip_address: Target IP address
            hostname: Resolved hostname
        """
        filename = f"recon_scan_{self.target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        
        try:
            with open(filename, 'w') as f:
                # Header
                f.write("=" * 80 + "\n")
                f.write("🔐 RECON SCANNER - SECURITY ASSESSMENT REPORT\n")
                f.write("=" * 80 + "\n")
                f.write(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Target: {self.target}\n")
                f.write(f"IP Address: {ip_address}\n")
                f.write(f"Hostname: {hostname}\n")
                f.write(f"Port Range: {self.start_port}-{self.end_port}\n")
                f.write("-" * 80 + "\n\n")
                
                # Scan summary
                f.write("📊 SCAN SUMMARY\n")
                f.write("-" * 80 + "\n")
                if not self.open_ports:
                    f.write("No open ports found in the specified range.\n")
                else:
                    f.write(f"Total Open Ports: {len(self.open_ports)}\n\n")
                    
                    # Detailed port information
                    f.write("🔍 DETAILED PORT ANALYSIS\n")
                    f.write("-" * 80 + "\n")
                    for port in sorted(self.open_ports):
                        result = self.scan_results[port]
                        f.write(f"\nPort {port}:\n")
                        f.write(f"  Status: {result['status']}\n")
                        f.write(f"  Service: {result['service']}\n")
                        if result['banner']:
                            f.write(f"  Banner: {result['banner']}\n")
                        if result['warning']:
                            f.write(f"  ⚠ SECURITY WARNING: {result['warning']}\n")
                    
                    # Security warnings summary
                    warnings = [p for p in self.open_ports if self.scan_results[p]['warning']]
                    if warnings:
                        f.write("\n" + "⚠" * 40 + "\n")
                        f.write("SECURITY WARNINGS SUMMARY\n")
                        f.write("⚠" * 40 + "\n")
                        for port in warnings:
                            f.write(f"  Port {port}: {self.scan_results[port]['warning']}\n")
                
                # Scan performance
                scan_time = self.end_time - self.start_time
                f.write("\n" + "-" * 80 + "\n")
                f.write(f"Total Scan Time: {scan_time:.2f} seconds\n")
                
                # Footer
                f.write("=" * 80 + "\n")
                f.write("END OF REPORT\n")
                f.write("=" * 80 + "\n")
            
            print(f"\n📄 Report saved successfully: {filename}")
            
        except Exception as e:
            print(f"❌ Error generating report: {e}")

def main():
    """Main function to handle command line arguments and run the scanner"""
    
    parser = argparse.ArgumentParser(
        description='Recon Scanner - Advanced Network Reconnaissance Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog='''
Examples:
  python recon_scanner.py scanme.nmap.org
  python recon_scanner.py 192.168.1.1 -p 1-1000
  python recon_scanner.py google.com -p 20-443 -t 100
        '''
    )
    
    parser.add_argument('target', help='Target IP address or domain name')
    parser.add_argument('-p', '--ports', default='1-1024',
                       help='Port range to scan (e.g., 1-1000, defaults to 1-1024)')
    parser.add_argument('-t', '--threads', type=int, default=30,
                       help='Number of threads for concurrent scanning (default: 50)')
    parser.add_argument('--version', action='version', version='Recon Scanner 1.0.0')
    
    args = parser.parse_args()
    
    # Parse port range
    try:
        if '-' in args.ports:
            start_port, end_port = map(int, args.ports.split('-'))
        else:
            start_port = end_port = int(args.ports)
        
        if start_port < 1 or end_port > 65535 or start_port > end_port:
            print("❌ Error: Invalid port range. Ports must be between 1-65535")
            sys.exit(1)
    except ValueError:
        print("❌ Error: Invalid port format. Use range like '1-1024' or single port '80'")
        sys.exit(1)
    
    # Validate target
    try:
        # Test if target is an IP or domain
        socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"❌ Error: Invalid target '{args.target}'")
        sys.exit(1)
    
    # Create and run scanner
    try:
        scanner = ReconScanner(
            target=args.target,
            start_port=start_port,
            end_port=end_port,
            max_threads=args.threads
        )
        scanner.run_scan()
    except KeyboardInterrupt:
        print("\n\n⚠ Scan interrupted by user")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Unexpected error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()