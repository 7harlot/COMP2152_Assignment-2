"""
Author: Benjamin Morrison
Assignment: #2
Description: Port Scanner — A tool that scans a target machine for open network ports
"""

import socket
import threading
import sqlite3
import os
import platform
import datetime

print(f"Python Version: {platform.python_version()}")
print(f"Operating System: {os.name}")

# Maps well-known port numbers to their service names
common_ports = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    3306: "MySQL",
    3389: "RDP",
    8080: "HTTP-Alt"
}


class NetworkTool:
    def __init__(self, target):
        self.__target = target

    # Q3: What is the benefit of using @property and @target.setter?
    # Using @property and @target.setter lets us control how the target attribute
    # is accessed and modified. Instead of exposing self.__target directly (which
    # could be set to anything), the setter validates the new value before storing it.
    # This encapsulation protects the object's internal state and prevents invalid
    # data (like an empty string) from being assigned.
    @property
    def target(self):
        return self.__target

    @target.setter
    def target(self, value):
        if value == "":
            print("Error: Target cannot be empty")
        else:
            self.__target = value

    def __del__(self):
        print("NetworkTool instance destroyed")


# Q1: How does PortScanner reuse code from NetworkTool?
# PortScanner inherits from NetworkTool by declaring class PortScanner(NetworkTool).
# This means PortScanner automatically gets the target property, its getter/setter
# validation logic, and the destructor from NetworkTool without rewriting them.
# For example, when PortScanner's constructor calls super().__init__(target), it
# reuses NetworkTool's __init__ to store and protect the target as a private attribute.
class PortScanner(NetworkTool):
    def __init__(self, target):
        super().__init__(target)
        self.scan_results = []
        self.lock = threading.Lock()

    def __del__(self):
        print("PortScanner instance destroyed")
        super().__del__()

    def scan_port(self, port):
        # Q4: What would happen without try-except here?
        # Without try-except, any network error (e.g., connection refused, timeout,
        # or unreachable host) would raise an unhandled exception and crash the entire
        # program. Since scan_port runs inside threads, an unhandled exception in one
        # thread could leave other threads hanging or cause unpredictable behaviour.
        # The try-except block lets us catch socket.error gracefully, print a helpful
        # message, and continue scanning the remaining ports.
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((self.target, port))
            status = "Open" if result == 0 else "Closed"
            service_name = common_ports.get(port, "Unknown")
            with self.lock:
                self.scan_results.append((port, status, service_name))
        except socket.error as e:
            print(f"Error scanning port {port}: {e}")
        finally:
            sock.close()

    def get_open_ports(self):
        return [result for result in self.scan_results if result[1] == "Open"]

    # Q2: Why do we use threading instead of scanning one port at a time?
    # Each port scan waits up to 1 second for a connection timeout. Scanning 1024
    # ports sequentially could take over 17 minutes in the worst case. Threading
    # allows all port scans to run concurrently so the total time is roughly equal
    # to one timeout instead of 1024. Without threads, the scanner would be far too
    # slow to be practical for even a small port range.
    def scan_range(self, start_port, end_port):
        threads = []
        for port in range(start_port, end_port + 1):
            t = threading.Thread(target=self.scan_port, args=(port,))
            threads.append(t)
        for t in threads:
            t.start()
        for t in threads:
            t.join()


def save_results(target, results):
    try:
        conn = sqlite3.connect("scan_history.db")
        cursor = conn.cursor()
        cursor.execute("""CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT,
            port INTEGER,
            status TEXT,
            service TEXT,
            scan_date TEXT
        )""")
        for port, status, service in results:
            cursor.execute(
                "INSERT INTO scans (target, port, status, service, scan_date) VALUES (?, ?, ?, ?, ?)",
                (target, port, status, service, str(datetime.datetime.now()))
            )
        conn.commit()
        conn.close()
    except sqlite3.Error as e:
        print(f"Database error: {e}")


def load_past_scans():
    try:
        conn = sqlite3.connect("scan_history.db")
        cursor = conn.cursor()
        cursor.execute("SELECT scan_date, target, port, service, status FROM scans")
        rows = cursor.fetchall()
        if rows:
            for row in rows:
                print(f"[{row[0]}] {row[1]} : Port {row[2]} ({row[3]}) - {row[4]}")
        else:
            print("No past scans found.")
        conn.close()
    except sqlite3.Error:
        print("No past scans found.")


# ============================================================
# MAIN PROGRAM
# ============================================================
if __name__ == "__main__":
    target = input("Enter target IP address (press Enter for 127.0.0.1): ").strip()
    if target == "":
        target = "127.0.0.1"

    start_port = None
    while start_port is None:
        try:
            start_port = int(input("Enter start port (1-1024): "))
            if not (1 <= start_port <= 1024):
                print("Port must be between 1 and 1024.")
                start_port = None
        except ValueError:
            print("Invalid input. Please enter a valid integer.")

    end_port = None
    while end_port is None:
        try:
            end_port = int(input("Enter end port (1-1024): "))
            if not (1 <= end_port <= 1024):
                print("Port must be between 1 and 1024.")
                end_port = None
            elif end_port < start_port:
                print("End port must be greater than or equal to start port.")
                end_port = None
        except ValueError:
            print("Invalid input. Please enter a valid integer.")

    scanner = PortScanner(target)
    print(f"Scanning {target} from port {start_port} to {end_port}...")
    scanner.scan_range(start_port, end_port)

    open_ports = scanner.get_open_ports()
    print(f"\n--- Scan Results for {target} ---")
    for port, status, service in sorted(open_ports):
        print(f"Port {port}: {status} ({service})")
    print("------")
    print(f"Total open ports found: {len(open_ports)}")

    save_results(target, scanner.scan_results)

    answer = input("\nWould you like to see past scan history? (yes/no): ").strip().lower()
    if answer == "yes":
        load_past_scans()


# Q5: New Feature Proposal
# I would add a Port Risk Classifier feature that categorizes each open port by
# security risk level (HIGH, MEDIUM, or LOW). It would use a nested if-statement
# to check whether the open port belongs to a known high-risk group (e.g., 21, 22,
# 23, 3389) or medium-risk group (e.g., 25, 110, 143, 3306), defaulting to LOW
# for everything else. This would help users quickly identify which open services
# pose the greatest security concern without needing external tools.
# Diagram: See diagram_101572409.png in the repository root
