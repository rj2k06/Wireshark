from scapy.all import * 
 
pkts = rdpcap("network_capture.pcapng") 
 
print("Number of packets:", len(pkts)) 
 
src_ips = set(pkt[IP].src for pkt in pkts if IP in pkt) 
print("Number of Source IPs:", len(src_ips)) 
 
dst_ips = set(pkt[IP].dst for pkt in pkts if IP in pkt) 
print("Number of Destination IPs:", len(dst_ips)) 
 
protocols = set(pkt.proto for pkt in pkts if IP in pkt) 
print("Number of protocols used:", len(protocols)) 
 
proto_count = {} 
for pkt in pkts: 
    if IP in pkt: 
        proto = pkt.proto 
        proto_count[proto] = proto_count.get(proto, 0) + 1 
 
print("Packets under each protocol:") 
for proto, count in proto_count.items(): 
    print(proto, ":", count) 