from scapy.all import *

def show_packet(packet):
    print(packet.summary())

print("Starting DNS Capture...Visit a New Website now!")
sniff(prn=show_packet, filter="udp port 53", count=5, timeout=30)
