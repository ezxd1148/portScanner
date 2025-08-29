from scapy.all import IP, TCP, sr
from concurrent.futures import ThreadPoolExecutor
import socket
import os
import time

version="0.0.2"

def view_target():
    try:
        print(target)
    except NameError:
        print("\nNo Target is Set")

def setHost():
    setHost = input("\nEnter Target's IP: ")
    return setHost

def grab_banner(ip, port):
    try:
        s = socket.socket()
        s.settimeout(0.2)
        s.connect((ip, port))
        banner = s.recv(1024).decode(errors="ignore")
        print(f"[+] {banner.strip()}")
    except:
        pass

def scan_ports(ip, start=1, end=100):
    totalOpen = 0
    totalClosed = 0
    totalUnknown = 0
    totalFiltered = 0
    
    p = range(start, end+1)
    pkts = IP(dst=target)/TCP(dport=p, flags="S")

    ans, unans = sr(pkts, timeout=2, verbose=0)

    results = {}

    open_ports = []

    print(f"[+] Scanning {ip}...")

    for sent, recv in ans:
        port = sent[TCP].dport
        if recv.haslayer(TCP):
            if recv[TCP].flags == 0x12:  # SYN+ACK
                results[port] = "OPEN"
                open_ports.append(port)
                totalOpen += 1
 
                sr(IP(dst=target)/TCP(dport=port, flags="R"), timeout=1, verbose=0)
            elif recv[TCP].flags == 0x14:  # RST+ACK
                results[port] = "CLOSED"
                totalClosed += 1
            else:
                results[port] = f"UNEXPECTED FLAGS ({recv[TCP].flags})"
                totalUnknown += 1
        else:
            results[port] = "UNKNOWN RESPONSE"
            totalUnknown += 1

    for pkt in unans:
        port = pkt[TCP].dport
        if port not in results:
            results[port] = "FILTERED"
            totalFiltered += 1

    with ThreadPoolExecutor(max_workers=50) as executor:
        for port in open_ports:
            executor.submit(grab_banner, ip, port)

    totalPort = totalOpen + totalClosed + totalFiltered + totalUnknown
    portOpenP = (totalOpen/totalPort) * 100
    portClosedP = (totalClosed/totalPort) * 100
    portUnknownP = (totalUnknown/totalPort) * 100
    portFilteredP = (totalFiltered/totalPort) * 100

    print(f"\nTotal Port Open: {totalOpen} Ports")
    print(f"\n[+] Ports open: {open_ports}")
    print(f"\nTotal Port Closed: {totalClosed} Ports")
    print(f"\nTotal Port Filtered: {totalFiltered} Ports")
    print(f"\nTotal Unknown Port Error: {totalUnknown} Ports")

    print(f"\nPercentage: \nTotal Open = {portOpenP}% \nTotal Closed = {portClosedP}% \nTotal Filtered = {portFilteredP}% \nTotal Unknown = {portUnknownP}%")

    return results

def banner():
    print("=" * 60)
    print(r"""     _       _                     
    | | __ _| |__  _ __ __ _ _ __  
 _  | |/ _` | '_ \| '__/ _` | '_ \ 
| |_| | (_| | |_) | | | (_| | | | |
 \___/ \__,_|_.__/|_|  \__,_|_| |_|
            by Afdhal""")
    print("=" * 60)

def clear():
    os.system('cls' if os.name == 'nt' else 'clear')

def menu():
    clear()
    banner()
    print(f"\nJabran port scanner {version}")
    print("\nSet Target Host - 1")
    print("\nScan Target Host - 2")
    print("\nView Current Target Set - 3")
    print("\nExit Tools - 0")
    try:
        getUserInput = int(input("\nEnter Number: "))
        return getUserInput
    except ValueError as e:
        print(f"Error {e}: Masukkan nombor betul-betul la bodo")

while True:
    getUserInput = menu()
    if getUserInput == 1:
        target = setHost()
        time.sleep(1)
        input("\nPress Enter To GO Back")
    elif getUserInput == 2:
        scan_ports(target, 1, 100)
        time.sleep(1)
        input("\nPress Enter To GO Back")
    elif getUserInput == 3:
        view_target()
        time.sleep(1)
        input("\nPress Enter To GO Back")
    elif getUserInput == 0:
        break