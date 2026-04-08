from scapy.all import *

pkts = rdpcap("capture.pcap")

total_packets = len(pkts)
data_size = sum(len(p) for p in pkts)
header_size = sum(len(p.payload) for p in pkts)

print("Total packets:", total_packets)
print("Total data size:", data_size)
print("Header size:", header_size)
