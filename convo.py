from scapy.all import *
from collections import defaultdict

pkts = rdpcap("capture.pcap")
pairs = defaultdict(int)

for p in pkts:
    if IP in p:
        pair = (p[IP].src, p[IP].dst)
        pairs[pair] += len(p)

max_pair = max(pairs, key=pairs.get)
print("Pair with max bytes:", max_pair)

print("Packets transferred per pair:")
for k,v in pairs.items():
    print(k, v)
