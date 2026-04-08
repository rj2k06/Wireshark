from scapy.all import *
import matplotlib.pyplot as plt
from collections import defaultdict

packets = rdpcap("capture.pcap")

tcp = defaultdict(int)
udp = defaultdict(int)
icmp = defaultdict(int)
dns = defaultdict(int)
arp = defaultdict(int)

for p in packets:
    t = int(p.time)

    if p.haslayer(TCP):
        tcp[t] += 1
    if p.haslayer(UDP):
        udp[t] += 1
    if p.haslayer(ICMP):
        icmp[t] += 1
    if p.haslayer(DNS):
        dns[t] += 1
    if p.haslayer(ARP):
        arp[t] += 1


def draw(data, title, filename):
    x = sorted(data.keys())
    y = [data[i] for i in x]

    if len(x) == 0:
        x = [0]
        y = [0]

    plt.figure()
    plt.plot(x, y)
    plt.title(title)
    plt.xlabel("Time")
    plt.ylabel("Packets")
    plt.savefig(filename)
    plt.close()


draw(tcp, "TCP Graph", "tcp.png")
draw(udp, "UDP Graph", "udp.png")
draw(icmp, "ICMP Graph", "icmp.png")
draw(dns, "DNS Graph", "dns.png")
draw(arp, "ARP Graph", "arp.png")

print("Graphs saved successfully")
