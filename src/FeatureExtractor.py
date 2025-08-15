import netStat as ns
import numpy as np
from scapy.all import *

class FE:
    def __init__(self,file_path,limit=np.inf):
        self.path = file_path
        self.limit = limit
        self.curPacketIndx = 0
        self.scapyin = None #used for parsing pcap with scapy

        ### Prep pcap ##
        self.__prep__()

        ### Prep Feature extractor (AfterImage) ###
        maxHost = 100000000000
        maxSess = 100000000000
        self.nstat = ns.netStat(np.nan, maxHost, maxSess)

    def __prep__(self):
        print("Reading PCAP file via Scapy...")
        self.scapyin = rdpcap(self.path)[:10000]
        self.limit = len(self.scapyin)
        print("Loaded " + str(len(self.scapyin)) + " Packets.")

    def get_next_vector(self):
        if self.curPacketIndx == self.limit:
            return []

        ### Parse next packet ###
        packet = self.scapyin[self.curPacketIndx]
        timestamp = packet.time
        framelen = len(packet)
        if packet.haslayer(IP):  # IPv4
            srcIP = packet[IP].src
            dstIP = packet[IP].dst
        elif packet.haslayer(IPv6):  # ipv6
            srcIP = packet[IPv6].src
            dstIP = packet[IPv6].dst
        else:
            srcIP = ''
            dstIP = ''

        if packet.haslayer(TCP):
            srcproto = str(packet[TCP].sport)
            dstproto = str(packet[TCP].dport)
        elif packet.haslayer(UDP):
            srcproto = str(packet[UDP].sport)
            dstproto = str(packet[UDP].dport)
        else:
            srcproto = ''
            dstproto = ''

        srcMAC = packet.src
        dstMAC = packet.dst
        if srcproto == '':  # it's a L2/L1 level protocol
            if packet.haslayer(ARP):  # is ARP
                srcproto = 'arp'
                dstproto = 'arp'
                srcIP = packet[ARP].psrc  # src IP (ARP)
                dstIP = packet[ARP].pdst  # dst IP (ARP)
            elif packet.haslayer(ICMP):  # is ICMP
                srcproto = 'icmp'
                dstproto = 'icmp'
            elif srcIP + srcproto + dstIP + dstproto == '':  # some other protocol
                srcIP = packet.src  # src MAC
                dstIP = packet.dst  # dst MAC

        label = ""
        if "ACK_Flooding" in str(self.path):
            label = "ACK_Flooding"
        elif "ARP_Spoofing" in str(self.path):
            label = "ARP_Spoofing"
        elif "Port_Scanning" in str(self.path):
            label = "Port_Scanning"
        elif "Service_Detection" in str(self.path):
            label = "Service_Detection"
        elif "SYN_Flooding" in str(self.path):
            label = "SYN_Flooding"
        elif "UDP_Flooding" in str(self.path):
            label = "UDP_Flooding"

        traffic_vector = (srcMAC, dstMAC, srcIP, srcproto, dstIP, dstproto, int(framelen), float(timestamp), label)

        self.curPacketIndx += 1

        try:
            nstat_values = self.nstat.updateGetStats(srcMAC, dstMAC, srcIP, srcproto, dstIP, dstproto, int(framelen), float(timestamp))
            return np.concatenate((traffic_vector, nstat_values))
        except Exception as e:
            print(e)
            return []

    def get_num_features(self):
        return len(self.nstat.getNetStatHeaders())

    def get_nstat_headers(self):
        return self.nstat.getNetStatHeaders()

    def get_traffic_vector_headers(self):
        return ["srcMAC", "dstMAC", "srcIP", "srcproto", "dstIP", "dstproto", "length", "timestamp", "Label"]

    def get_all_headers(self):
        return self.get_traffic_vector_headers() + self.get_nstat_headers()
